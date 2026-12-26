#!/usr/bin/env python3
"""Install one locked Compose project in the working directory, or restart its lock."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import install_release, offline_build

BASE = "compose.yaml"
LOCK = "compose.override.yaml"
PUBLISHING = ".frontiercloud-install"
KEY = "FRONTIERCLOUD_REVISION"
REVISION = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?FRONTIERCLOUD_REVISION[ \t]*=([^\n]*)$")
META = "x-frontiercloud"


def revision(text: str) -> str:
    values = REVISION.findall(text)
    if len(values) > 1:
        raise ValueError("Only one FRONTIERCLOUD_REVISION assignment is allowed")
    if not values:
        return ""
    raw = values[0].strip()
    value = raw.split("#", 1)[0].strip()
    if value[:1] in ('"', "'") and len(value) >= 2 and value.endswith(value[0]):
        value = value[1:-1]
    if value and not re.fullmatch("[0-9a-f]{40}", value):
        raise ValueError("Leave FRONTIERCLOUD_REVISION blank or supply the full commit")
    return value


def pin(text: str, sha: str) -> str:
    line = f"{KEY}={sha}"
    if REVISION.search(text):
        return REVISION.sub(line, text)
    return text.rstrip("\n") + "\n" + line + "\n"


def compose(project: Path, files: Path, *args: str, locked: bool = False, capture: bool = False):
    command = ["docker", "compose", "--project-directory", str(project),
               "--env-file", str(files / ".env"), "-f", str(files / BASE)]
    if locked:
        command += ["-f", str(files / LOCK)]
    command.extend(args)
    if capture:
        return subprocess.check_output(command, text=True)
    subprocess.run(command, check=True, stdin=subprocess.DEVNULL)


def model(project: Path, files: Path, locked: bool = False) -> dict:
    return json.loads(compose(project, files, "config", "--format", "json",
                              locked=locked, capture=True))


def check_fresh(config: dict) -> None:
    label = "label=com.docker.compose.project=" + config["name"]
    volumes = {v["name"] for v in config.get("volumes", {}).values()}
    existing = set(subprocess.check_output(["docker", "volume", "ls", "-q"], text=True).split())
    if volumes & existing or subprocess.check_output(["docker", "ps", "-aq", "--filter", label]).strip():
        raise ValueError("Existing volumes or containers. Recover the original installation lock")
    data = Path(binding(config)["data"])
    if data.exists() and any(data.iterdir()):
        raise ValueError("Data already exists. Use the matching project and lock")


def binding(config: dict) -> dict:
    web = config["services"]["web"]
    data = next(v["source"] for v in web["volumes"] if v["target"] == "/app/data")
    return {"project": config["name"], "data": data,
            "volumes": sorted(v["name"] for v in config.get("volumes", {}).values()),
            "role": web["environment"].get("STORAGE_TRANSPORT", "site")}


def repository_tag(image: str) -> str:
    return image.split("@")[0].removeprefix("docker.io/").removeprefix("library/")


def service_images(config: dict, refs: dict[str, str], pinned: dict | None) -> dict:
    entries = {}
    web = config["services"]["web"]["image"]
    for name, service in config["services"].items():
        key = "web" if service["image"] == web else name
        if pinned is None:
            image = refs[key]
        else:
            image = pinned["services"][name]["image"]
            if key in ("redis", "stun"):
                expected = service["image"]
                if repository_tag(image) != repository_tag(expected):
                    raise ValueError(f"Unexpected infrastructure image for {name}")
            elif image != refs[key]:
                raise ValueError(f"Registry digest changed for {name}")
            if not re.search(r"@sha256:[0-9a-f]{64}$", image):
                raise ValueError(f"Missing digest for {name}")
        entries[name] = {"image": image, "pull_policy": "never"}
    return entries


def image_ids(services: dict) -> dict[str, str]:
    names = sorted({entry["image"] for entry in services.values()})
    ids = subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{.Id}}", *names], text=True).splitlines()
    return dict(zip(names, ids, strict=True))


def install(project: Path, text: str, storage: bool, offline: bool) -> None:
    requested = revision(text)
    if offline:
        sha = offline_build.verify_kit(ROOT, requested)
        source = offline_build.source_yaml(ROOT, storage)
    else:
        sha, source, refs = install_release.resolve(requested, storage)

    # Resolve bind mounts against the permanent project, never the staging folder.
    with tempfile.TemporaryDirectory(dir=project) as work:
        files = Path(work)
        (files / BASE).write_bytes(source)
        (files / ".env").write_text(pin(text, sha), encoding="utf-8")
        config = model(project, files)
        check_fresh(config)
        if not storage and config["services"]["web"]["environment"].get("STORAGE_ENDPOINT"):
            raise ValueError("Use --storage with storage settings")
        if offline:
            refs = offline_build.build(ROOT, sha, storage)
            entries = service_images(config, refs, None)
        else:
            compose(project, files, "config", "--lock-image-digests", "-o", str(files / LOCK))
            entries = service_images(config, refs, model(project, files, True))
            compose(project, files, "pull", locked=True)
        metadata = {"revision": sha, "binding": binding(config),
                    "base_sha256": hashlib.sha256(source).hexdigest(),
                    "services": {k: v["image"] for k, v in entries.items()},
                    "ids": image_ids(entries)}
        (files / LOCK).write_text(json.dumps(
            {META: metadata, "services": entries}, indent=2) + "\n", encoding="utf-8")
        validate(model(project, files, True), metadata)
        # The atomic rename publishes one recoverable, fully validated install.
        # A fresh invocation resumes this selection without consulting main.
        (files / "settings.sha256").write_text(hashlib.sha256(text.encode()).hexdigest())
        os.replace(files, project / PUBLISHING)
    finish_install(project)


def finish_install(project: Path) -> None:
    pending = project / PUBLISHING
    original = pending / "settings.sha256"
    if (pending / ".env").exists():
        text = (project / ".env").read_text(encoding="utf-8")
        if hashlib.sha256(text.encode()).hexdigest() != original.read_text():
            raise ValueError("Settings changed during installation. Restore the original .env to resume")
    for name in (".env", BASE, LOCK):
        if (pending / name).exists():
            os.replace(pending / name, project / name)
    original.unlink(missing_ok=True)
    pending.rmdir()


def ensure_install(project: Path, storage: bool, offline: bool) -> None:
    if (project / PUBLISHING).exists():
        finish_install(project)
    elif not (project / LOCK).exists():
        if (project / BASE).exists():
            raise ValueError("An existing project lacks its lock. Restore it before starting")
        install(project, (project / ".env").read_text(encoding="utf-8"), storage, offline)


def validate(config: dict, meta: dict) -> None:
    if binding(config) != meta["binding"]:
        raise ValueError("Project, data location or role differs from the existing lock")
    services = config["services"]
    images = {k: v["image"] for k, v in services.items()}
    if images != meta["services"] or any(v.get("pull_policy") != "never" for v in services.values()):
        raise ValueError("Service images differ from the installation lock")
    if image_ids(services) != meta["ids"]:
        raise ValueError("Local images do not match the installation lock")


def start(project: Path) -> None:
    lock = json.loads((project / LOCK).read_text(encoding="utf-8"))
    meta = lock[META]
    sha = revision((project / ".env").read_text(encoding="utf-8"))
    if not sha or sha != meta["revision"]:
        raise ValueError("Restore the original revision. An existing project cannot select main again")
    if hashlib.sha256((project / BASE).read_bytes()).hexdigest() != meta["base_sha256"]:
        raise ValueError("Restore the original Compose file")
    config = model(project, project, True)
    validate(config, meta)
    print(f"Starting {config['name']} at {sha}", flush=True)
    compose(project, project, "up", "-d", "--no-build", "--pull", "never",
            "--wait", "--wait-timeout", "600", locked=True)
    # The controller evaluates whether TLS is enabled and checks the serving certificate.
    deadline = time.monotonic() + 120
    while True:
        try:
            compose(project, project, "exec", "-T", "web", "/app/frontiercloud",
                    "certificate-ready", locked=True)
            break
        except subprocess.CalledProcessError:
            if time.monotonic() >= deadline:
                raise ValueError("Certificate controller or HTTPS pending. Check certificate-status and retry with this lock")
            time.sleep(3)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--prepare-offline", type=Path, metavar="DEST", help="export source and build inputs")
    modes.add_argument("--offline", action="store_true", help="build on the disconnected host from the kit")
    parser.add_argument("--storage", action="store_true", help="install the storage profile")
    args = parser.parse_args()
    os.umask(0o077)
    if args.prepare_offline:
        offline_build.prepare(ROOT, args.prepare_offline)
        return
    project = Path.cwd()
    if not (project / ".env").is_file():
        raise ValueError("Create .env in the project directory before installing")
    if KEY in os.environ:
        raise ValueError("Unset the exported revision and use the project's .env")
    import fcntl
    directory = os.open(project, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ensure_install(project, args.storage, args.offline)
        start(project)
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, tarfile.TarError) as error:
        sys.exit(f"Installation stopped: {error}")
