"""Prepare build inputs while connected. Compile the frozen source without a network."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from scripts.offline_recipes import dependency_recipes, offline_recipes


SOURCE = ("Dockerfile", "Dockerfile.gin", "go.mod", "go.sum", "cmd", "internal",
          "migrations", "protocol", "static", "nginx", "docker-compose.yaml",
          "docker-compose.storage.yaml", ".env.example", ".env.storage.example")
DRIVERS = ("deploy.py", "install_release.py", "registry_images.py", "offline_build.py",
           "offline_recipes.py", "__init__.py")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def extract(archive: Path, directory: Path) -> None:
    with tarfile.open(archive) as snapshot:
        snapshot.extractall(directory, filter="data")


def input_tags(revision: str) -> dict[str, str]:
    return {key: f"frontiercloud-input-{key}:{revision}" for key in
            ("go", "web-runtime", "nginx-build", "nginx-runtime", "redis", "stun")}


def prepare(root: Path, destination: Path) -> None:
    """Package a Git snapshot, build dependencies and infrastructure images only."""
    git = ["git", "-C", str(root)]
    revision = subprocess.check_output([*git, "rev-parse", "--verify", "HEAD^{commit}"],
                                       text=True).strip()
    destination = destination.resolve()
    if destination.exists():
        raise ValueError("Choose a new directory for the offline kit")
    with tempfile.TemporaryDirectory(dir=destination.parent) as work:
        stage = Path(work)
        kit = stage / "kit"
        kit.mkdir()
        archive = kit / "source.tar"
        subprocess.run([*git, "archive", "--format=tar", "-o", str(archive),
                        revision, "--", *SOURCE, *("scripts/" + d for d in DRIVERS)], check=True)
        source = stage / "source"
        extract(archive, source)
        shutil.copytree(source / "scripts", kit / "scripts")
        for example in (".env.example", ".env.storage.example"):
            shutil.copyfile(source / example, kit / example)
        context = stage / "modules"
        context.mkdir()
        for name in ("go.mod", "go.sum"):
            shutil.copyfile(source / name, context / name)

        tags = input_tags(revision)
        for key, recipe in dependency_recipes(source).items():
            subprocess.run(["docker", "build", "-t", tags[key], "-f", "-", str(context)],
                           input=recipe, text=True, check=True)
        # Get infrastructure versions from the same snapshot as the source.
        model = json.loads(subprocess.check_output(
            ["docker", "compose", "-f", str(source / "docker-compose.yaml"),
             "config", "--format", "json"], env={**os.environ, "FRONTIERCLOUD_REVISION": revision}))
        for key in ("redis", "stun"):
            image = model["services"][key]["image"]
            subprocess.run(["docker", "pull", image], check=True)
            subprocess.run(["docker", "tag", image, tags[key]], check=True)
        inputs = kit / "inputs.tar"
        subprocess.run(["docker", "image", "save", "-o", str(inputs), *tags.values()], check=True)
        (kit / "kit.json").write_text(json.dumps(
            {"revision": revision, "source": sha256(archive), "inputs": sha256(inputs)},
            indent=2) + "\n", encoding="utf-8")
        kit.rename(destination)
    print(f"Offline kit {revision} is ready in {destination}")


def verify_kit(kit: Path, requested: str) -> str:
    manifest = json.loads((kit / "kit.json").read_text(encoding="utf-8"))
    revision = manifest["revision"]
    if not re.fullmatch("[a-f0-9]{40}", revision) or (requested and requested != revision):
        raise ValueError("Offline source does not match the requested revision")
    for name in ("source", "inputs"):
        if sha256(kit / (name + ".tar")) != manifest[name]:
            raise ValueError(f"Corrupt offline {name} archive")
    with tarfile.open(kit / "source.tar") as source:
        if source.pax_headers.get("comment") != revision:
            raise ValueError("Kit revision differs from the Git snapshot")
        for driver in DRIVERS:
            name = "scripts/" + driver
            if source.extractfile(name).read() != (kit / name).read_bytes():
                raise ValueError("Installer scripts are not from this kit")
    return revision


def build_service(ref: str, dockerfile: str, revision: str) -> dict:
    return {"image": ref, "pull_policy": "never",
            "build": {"context": ".", "dockerfile": dockerfile, "network": "none",
                      "args": {"REVISION": revision}, "pull": False}}


def source_yaml(kit: Path, storage: bool) -> bytes:
    name = "docker-compose.storage.yaml" if storage else "docker-compose.yaml"
    with tarfile.open(kit / "source.tar") as source:
        return source.extractfile(name).read()


def build(kit: Path, revision: str, storage: bool) -> dict[str, str]:
    tags = input_tags(revision)
    subprocess.run(["docker", "image", "load", "-i", str(kit / "inputs.tar")], check=True)
    subprocess.run(["docker", "image", "inspect", *tags.values()],
                   stdout=subprocess.DEVNULL, check=True)
    with tempfile.TemporaryDirectory() as work:
        source = Path(work)
        extract(kit / "source.tar", source)
        recipes = offline_recipes(source, tags)
        # A second install must not retag images used by the first one.
        suffix = revision + "-" + os.urandom(6).hex()
        refs = {}
        if not storage:
            for key in ("redis", "stun"):
                refs[key] = f"frontiercloud-local-{key}:{suffix}"
                subprocess.run(["docker", "tag", tags[key], refs[key]], check=True)
        for name in (("web",) if storage else ("web", "nginx")):
            # Build one service at a time. No .env or deployed data in this context.
            ref = f"frontiercloud-local-{name}:{suffix}"
            dockerfile = f"Dockerfile.offline-{name}"
            (source / dockerfile).write_text(recipes[name], encoding="utf-8")
            service = build_service(ref, dockerfile, revision)
            plan = source / "build.json"
            plan.write_text(json.dumps({"services": {name: service}}), encoding="utf-8")
            subprocess.run(["docker", "compose", "-p", "frontiercloud-offline-build",
                            "-f", str(plan), "build", "--no-cache", name],
                           cwd=source, check=True)
            refs[name] = ref
        return refs
