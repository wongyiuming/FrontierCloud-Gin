"""Exercise real Git snapshots and kit integrity without running a Docker daemon."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from scripts import offline_build as offline


ROOT = Path(__file__).resolve().parents[1]


class OfflineKitTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.repo = Path(work.name) / "repo"
        self.kit = Path(work.name) / "kit"
        self.repo.mkdir()
        self.committed = {name: (ROOT / name).read_bytes() for name in (
            "Dockerfile", "Dockerfile.gin", "nginx/Dockerfile", "go.mod", "go.sum",
            ".env.example", ".env.storage.example", *("scripts/" + d for d in offline.DRIVERS))}
        self.committed.update({
            "cmd/main.go": b"package main\n", "internal/service.go": b"package service\n",
            "migrations/schema.go": b"package migrations\n", "protocol/contract": b"contract\n",
            "static/index.html": b"committed\n", "docker-compose.storage.yaml": b"services: {}\n",
            "docker-compose.yaml": json.dumps({"services": {
                "redis": {"image": "fixture-redis:1"}, "stun": {"image": "fixture-stun:2"},
            }}).encode(),
        })
        # Even accidentally tracked operator state must stay outside the source archive.
        excluded = {name: b"private fixture\n" for name in
                    (".env", "data/key", "storage-data/session", "scripts/unrelated.py")}
        for name, data in {**self.committed, **excluded}.items():
            path = self.repo / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)

        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        environment.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        git = ["git", "-C", str(self.repo), "-c", "core.autocrlf=false"]
        subprocess.run([*git, "init", "-q"], env=environment, check=True)
        subprocess.run([*git, "add", "-f", "."], env=environment, check=True)
        subprocess.run([*git, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "commit", "-qm", "offline fixture"], env=environment, check=True)
        self.revision = subprocess.check_output([*git, "rev-parse", "HEAD"],
                                                text=True, env=environment).strip()
        for name in ("go.mod", "static/index.html", "static/untracked", ".env.example",
                     "docker-compose.yaml", "scripts/deploy.py"):
            (self.repo / name).write_bytes(b"uncommitted\n")

        self.built = {}
        self.pulled = []
        self.tagged = {}
        self.saved = []
        run = subprocess.run

        def capture(command, **options):
            if command[0] == "git":
                self.assertIn(command[3], ("rev-parse", "archive"))
                return run(command, env=environment, **options)
            self.assertEqual(command[0], "docker")
            output = b""
            if command[1] == "build":
                context = Path(command[-1])
                self.assertEqual(set(p.name for p in context.iterdir()), {"go.mod", "go.sum"})
                for path in context.iterdir():
                    self.assertEqual(path.read_bytes(), self.committed[path.name])
                self.built[command[command.index("-t") + 1]] = options["input"]
            elif command[1] == "compose" and "config" in command:
                self.assertEqual(options["env"]["FRONTIERCLOUD_REVISION"], self.revision)
                output = Path(command[command.index("-f") + 1]).read_bytes()
                self.assertEqual(output, self.committed["docker-compose.yaml"])
            elif command[1] == "pull":
                self.pulled.append(command[-1])
            elif command[1] == "tag":
                self.tagged[command[-1]] = command[-2]
            elif command[1:3] == ["image", "save"]:
                path = command.index("-o") + 1
                with tarfile.open(command[path], "w"):
                    pass
                self.saved = command[path + 1:]
            else:
                self.fail(f"Unexpected process {command}")
            return subprocess.CompletedProcess(command, 0, stdout=output)

        commands = patch.object(subprocess, "run", capture)
        commands.start()
        self.addCleanup(commands.stop)
        with patch("builtins.print"):
            offline.prepare(self.repo, self.kit)

    def test_only_committed_sources_and_dependency_images_are_packaged(self):
        with tarfile.open(self.kit / "source.tar") as snapshot:
            self.assertEqual(snapshot.pax_headers["comment"], self.revision)
            contents = {f.name: snapshot.extractfile(f).read() for f in snapshot if f.isfile()}
        self.assertEqual(contents, self.committed)
        for driver in ("deploy.py", "install_release.py", "registry_images.py", "offline_build.py",
                       "offline_recipes.py"):
            self.assertIn("scripts/" + driver, contents)
        for name in (".env.example", ".env.storage.example", *("scripts/" + d for d in offline.DRIVERS)):
            self.assertEqual((self.kit / name).read_bytes(), self.committed[name])
        for storage, filename in ((False, "docker-compose.yaml"), (True, "docker-compose.storage.yaml")):
            self.assertEqual(offline.source_yaml(self.kit, storage), self.committed[filename])
        dependencies = offline.dependency_recipes(ROOT)
        tags = offline.input_tags(self.revision)
        self.assertEqual(self.built, {tags[k]: v for k, v in dependencies.items()})
        self.assertCountEqual(self.pulled, ["fixture-redis:1", "fixture-stun:2"])
        self.assertEqual(self.tagged, {tags["redis"]: "fixture-redis:1", tags["stun"]: "fixture-stun:2"})
        self.assertCountEqual(self.saved, [*self.built, *self.tagged])
        self.assertTrue(all(name.startswith("frontiercloud-input-") and name.endswith(":" + self.revision)
                            for name in self.saved))

    def test_verify_ties_both_archives_and_requested_revision_to_git(self):
        manifest = self.kit / "kit.json"
        metadata = json.loads(manifest.read_bytes())
        for revision in ("", self.revision):
            self.assertEqual(offline.verify_kit(self.kit, revision), self.revision)
        for name in ("source", "inputs"):
            path = self.kit / (name + ".tar")
            original = path.read_bytes()
            self.assertEqual(hashlib.sha256(original).hexdigest(), metadata[name])
            path.write_bytes(original + b"changed")
            with self.subTest(name=name), self.assertRaises(ValueError):
                offline.verify_kit(self.kit, "")
            path.write_bytes(original)
        other = "0" * 40
        with self.assertRaises(ValueError):
            offline.verify_kit(self.kit, other)
        manifest.write_text(json.dumps({**metadata, "revision": other}), encoding="utf-8")
        with self.assertRaises(ValueError):
            offline.verify_kit(self.kit, other)

    def test_reject_replaced_driver_even_when_archives_match(self):
        for name in offline.DRIVERS:
            path = self.kit / "scripts" / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n# another release\n")
            with self.subTest(driver=name), self.assertRaises(ValueError):
                offline.verify_kit(self.kit, self.revision)
            path.write_bytes(original)

    def test_existing_destination_is_never_replaced(self):
        original = (self.kit / "kit.json").read_bytes()
        with self.assertRaises(ValueError):
            offline.prepare(self.repo, self.kit)
        self.assertEqual((self.kit / "kit.json").read_bytes(), original)


class OfflineServiceTests(unittest.TestCase):
    def test_source_build_has_local_tag_and_no_network_or_pull(self):
        revision = "a" * 40
        for component in ("web", "nginx"):
            tag = f"frontiercloud-local-{component}:{revision}-123456abcdef"
            dockerfile = f"Dockerfile.offline-{component}"
            service = offline.build_service(tag, dockerfile, revision)
            self.assertEqual(service["image"], tag)
            self.assertEqual(service["pull_policy"], "never")
            build = service["build"]
            self.assertEqual(build["context"], ".")
            self.assertEqual(build["dockerfile"], dockerfile)
            self.assertEqual(build["network"], "none")
            self.assertIs(build["pull"], False)
            self.assertEqual(build["args"]["REVISION"], revision)
