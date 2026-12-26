"""Installer regressions with local files and a simulated Docker CLI."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import deploy


REV = "a1" * 20
KEY = deploy.KEY


class RevisionTests(unittest.TestCase):
    def test_blank_or_absent_is_pinned_once_and_preserves_settings(self):
        for assignment in ("", f"{KEY}=", f"{KEY}='' # automatic", f"# {KEY}=main"):
            with self.subTest(assignment=assignment):
                text = f"SERVER_NAME=fixture.test\n{assignment}\nTLS_ENABLED=false\n"
                self.assertEqual(deploy.revision(text), "")
                pinned = deploy.pin(text, REV)
                self.assertEqual(deploy.revision(pinned), REV)
                self.assertEqual(deploy.pin(pinned, REV), pinned)
                self.assertIn("SERVER_NAME=fixture.test\n", pinned)
                self.assertIn("TLS_ENABLED=false\n", pinned)

    def test_full_commit_accepts_quotes_export_and_comment(self):
        for line in (f"{KEY}={REV}", f' export {KEY} = "{REV}" # pinned', f"{KEY}='{REV}'"):
            with self.subTest(line=line):
                self.assertEqual(deploy.revision(line), REV)
                self.assertEqual(deploy.pin(line, REV), f"{KEY}={REV}")

    def test_reject_invalid_or_duplicate_assignment(self):
        for value in ("main", "latest", "v1.0.0", REV[:8], REV.upper(), REV + "a", '"', "'" + REV,
                      REV + " extra", "g" * 40, f"\nexport {KEY}={REV}", f"{REV}\n {KEY}={REV}"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                deploy.revision(f"{KEY}={value}\n")


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name)
        self.data = self.project / "data"
        self.env = self.project / ".env"
        self.text = f"SERVER_NAME=fixture.test\n{KEY}=\n"
        self.env.write_text(self.text, encoding="utf-8")
        self.base = self.project / deploy.BASE
        self.lock = self.project / deploy.LOCK
        self.config = {
            "name": "fixture",
            "volumes": {"secrets": {"name": "fixture_secrets"}},
            "services": {
                "web": {"image": "web:" + REV, "environment": {"TLS_ENABLED": "false"},
                        "volumes": [{"source": str(self.data), "target": "/app/data"}]},
                "secrets-init": {"image": "web:" + REV},
                "nginx": {"image": "nginx:" + REV},
                "redis": {"image": "redis:7"},
                "stun": {"image": "coturn/coturn:4"},
            },
        }
        self.source = b"services: {}\n"
        self.pins = {name: service["image"] + "@sha256:" + "1" * 64
                     for name, service in self.config["services"].items()}
        self.pins["redis"] = "docker.io/library/" + self.pins["redis"]
        refs = {name: self.pins[name] for name in ("web", "nginx")}
        self.resolve = self.mock(deploy.install_release, "resolve", return_value=(REV, self.source, refs))
        self.verify = self.mock(deploy.offline_build, "verify_kit", return_value=REV)
        self.mock(deploy.offline_build, "source_yaml", return_value=self.source)
        self.build = self.mock(deploy.offline_build, "build")
        self.mock(subprocess, "run", side_effect=self.docker)
        self.commands = []
        self.volumes = "unrelated_volume"
        self.containers = ""
        self.changed_id = False
        self.fail_pull = False

    def mock(self, target, name, **options):
        mock = patch.object(target, name, **options)
        self.addCleanup(mock.stop)
        return mock.start()

    def docker(self, cmd, **options):
        self.assertEqual(cmd[0], "docker")
        self.commands.append(cmd)
        result = ""
        if cmd[1:3] == ["volume", "ls"]:
            result = self.volumes
        elif cmd[1] == "ps":
            self.assertIn("label=com.docker.compose.project=fixture", cmd)
            result = self.containers
        elif cmd[1:3] == ["image", "inspect"]:
            names = cmd[cmd.index("--format") + 2:]
            result = "".join("sha256:" + hashlib.sha256((ref + str(self.changed_id)).encode()).hexdigest()
                             + "\n" for ref in names)
        elif cmd[1] == "compose":
            self.assertEqual(Path(cmd[cmd.index("--project-directory") + 1]), self.project)
            files = [Path(cmd[i + 1]) for i, arg in enumerate(cmd) if arg == "-f"]
            self.assertEqual(files[0].read_bytes(), self.source)
            if "--lock-image-digests" in cmd:
                pins = {k: {"image": ref} for k, ref in self.pins.items()}
                Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps({"services": pins}), encoding="utf-8")
            elif "config" in cmd:
                model = json.loads(json.dumps(self.config))
                if len(files) == 2:
                    for name, values in json.loads(files[1].read_bytes())["services"].items():
                        model["services"][name].update(values)
                result = json.dumps(model)
            else:
                self.assertEqual([p.name for p in files], [deploy.BASE, deploy.LOCK])
                if "pull" in cmd and self.fail_pull:
                    raise subprocess.CalledProcessError(1, cmd)
                self.assertTrue("pull" in cmd or "up" in cmd or cmd[-1] == "certificate-ready")
        else:
            self.fail(f"Unexpected command {cmd}")
        return subprocess.CompletedProcess(cmd, 0, stdout=result if options.get("text") else result.encode())

    def assert_uninstalled(self):
        self.assertFalse(self.lock.exists())
        self.assertFalse(self.base.exists())
        self.assertEqual(self.env.read_text(encoding="utf-8"), self.text)
        self.assertFalse(any("up" in cmd for cmd in self.commands))

    def test_restart_uses_only_locked_local_images(self):
        deploy.install(self.project, self.text, False, False)
        self.assertEqual(deploy.revision(self.env.read_text(encoding="utf-8")), REV)
        self.assertEqual(json.loads(self.lock.read_bytes())[deploy.META]["services"], self.pins)
        self.assertEqual(sum("pull" in cmd for cmd in self.commands), 1)
        self.commands.clear()
        with patch("builtins.print"):
            deploy.start(self.project)
            deploy.start(self.project)
        self.resolve.assert_called_once_with("", False)
        self.verify.assert_not_called()
        self.build.assert_not_called()
        self.assertFalse(any("pull" in cmd or "--lock-image-digests" in cmd for cmd in self.commands))
        starts = [cmd for cmd in self.commands if "up" in cmd]
        self.assertEqual(len(starts), 2)
        for command in starts:
            self.assertIn("--no-build", command)
            self.assertEqual(command[command.index("--pull") + 1], "never")

    def test_certificate_check_uses_the_controller_for_every_tls_setting(self):
        deploy.install(self.project, self.text, False, False)
        for setting in ("true", "1", "t", "false"):
            self.commands.clear()
            self.config["services"]["web"]["environment"]["TLS_ENABLED"] = setting
            with self.subTest(setting=setting), patch("builtins.print"):
                deploy.start(self.project)
                self.assertEqual(self.commands[-1][-5:], [
                    "exec", "-T", "web", "/app/frontiercloud", "certificate-ready"])

    def test_restart_refuses_binding_image_digest_or_local_id_drift(self):
        deploy.install(self.project, self.text, False, False)
        self.commands.clear()
        web = self.config["services"]["web"]
        for mapping, change in (
            (self.config, {"name": "another"}),
            (web["volumes"][0], {"source": str(self.project / "other")}),
            (self.config["volumes"]["secrets"], {"name": "other_secrets"}),
            (web["environment"], {"STORAGE_TRANSPORT": "relay"}),
        ):
            with self.subTest(change=change), patch.dict(mapping, change), self.assertRaises(ValueError):
                deploy.start(self.project)
        original = self.lock.read_bytes()
        for change in ({"image": "web@sha256:" + "b" * 64}, {"pull_policy": "always"}):
            edited = json.loads(original)
            edited["services"]["web"].update(change)
            self.lock.write_text(json.dumps(edited), encoding="utf-8")
            with self.subTest(change=change), self.assertRaises(ValueError):
                deploy.start(self.project)
        self.lock.write_bytes(original)
        self.changed_id = True
        with self.assertRaises(ValueError):
            deploy.start(self.project)
        self.assertFalse(any("up" in cmd or "pull" in cmd for cmd in self.commands))

    def test_changed_revision_or_yaml_rejected_before_docker(self):
        deploy.install(self.project, self.text, False, False)
        self.commands.clear()
        for rev in ("", "b" * 40):
            self.env.write_text(f"{KEY}={rev}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                deploy.start(self.project)
        self.env.write_text(f"{KEY}={REV}\n", encoding="utf-8")
        self.base.write_bytes(self.source + b"# changed\n")
        with self.assertRaises(ValueError):
            deploy.start(self.project)
        self.assertEqual(self.commands, [])
        self.resolve.assert_called_once()

    def test_registry_failure_or_changed_pins_never_fall_back_to_local_build(self):
        for name, ref in (("web", "web:" + REV + "@sha256:" + "2" * 64),
                          ("redis", "redis:7"), ("stun", "other:4@sha256:" + "1" * 64)):
            with self.subTest(name=name), patch.dict(self.pins, {name: ref}), self.assertRaises(ValueError):
                deploy.install(self.project, self.text, False, False)
            self.assert_uninstalled()
        self.assertFalse(any("pull" in cmd for cmd in self.commands))
        self.fail_pull = True
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.install(self.project, self.text, False, False)
        self.assert_uninstalled()
        self.resolve.side_effect = ValueError("unpublished")
        with self.assertRaises(ValueError):
            deploy.install(self.project, self.text, False, False)
        self.assert_uninstalled()
        self.verify.assert_not_called()
        self.build.assert_not_called()

    def test_settings_changed_during_install_remain_untouched(self):
        text = self.text + "LOG_LEVEL=warning\n"
        self.env.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Settings changed"):
            deploy.install(self.project, self.text, False, False)
        self.assertEqual(self.env.read_text(encoding="utf-8"), text)
        self.assertFalse(self.lock.exists())
        self.assertFalse(self.base.exists())

    def test_offline_storage_never_resolves_or_pulls_on_failure_or_retry(self):
        services = self.config["services"]
        self.config["services"] = {k: services[k] for k in ("web", "secrets-init")}
        services["web"]["environment"]["STORAGE_TRANSPORT"] = "relay"
        self.build.side_effect = subprocess.CalledProcessError(1, ["docker", "compose", "build"])
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.install(self.project, self.text, True, True)
        self.assert_uninstalled()
        self.build.side_effect = None
        local = "frontiercloud-local-web:" + REV + "-123456abcdef"
        self.build.return_value = {"web": local}
        deploy.install(self.project, self.text, True, True)
        meta = json.loads(self.lock.read_bytes())[deploy.META]
        self.assertEqual(meta["services"], {"web": local, "secrets-init": local})
        self.assertEqual(meta["binding"]["role"], "relay")
        with patch("builtins.print"):
            deploy.start(self.project)
        self.resolve.assert_not_called()
        self.assertEqual(self.build.call_count, 2)
        self.assertFalse(any("pull" in cmd or "--lock-image-digests" in cmd for cmd in self.commands))

    def test_offline_existing_project_rejected_before_loading_or_building(self):
        self.text = deploy.pin(self.text, REV)
        self.env.write_text(self.text, encoding="utf-8")
        self.data.mkdir()
        for state in ("volumes", "containers", "data"):
            self.volumes = "fixture_secrets" if state == "volumes" else ""
            self.containers = "fixture-container" if state == "containers" else ""
            if state == "data":
                (self.data / "existing").write_bytes(b"preserve")
            with self.subTest(state=state), self.assertRaises(ValueError):
                deploy.install(self.project, self.text, True, True)
            self.assert_uninstalled()
        self.verify.assert_called_with(deploy.ROOT, REV)
        self.build.assert_not_called()
        self.resolve.assert_not_called()
        self.assertEqual((self.data / "existing").read_bytes(), b"preserve")

    def test_each_publish_boundary_recovers_same_lock_without_resolution(self):
        for name in (".env", deploy.BASE, deploy.LOCK):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                self.project = Path(directory)
                self.env = self.project / ".env"
                self.env.write_text(self.text, encoding="utf-8")
                self.commands.clear()
                self.resolve.reset_mock()
                replace = os.replace

                def interrupt(src, dst):
                    if dst == self.project / name:
                        raise OSError("interruption")
                    replace(src, dst)

                with patch.object(os, "replace", side_effect=interrupt), self.assertRaises(OSError):
                    deploy.ensure_install(self.project, False, False)
                self.assertFalse((self.project / deploy.LOCK).exists())
                self.assertFalse(any("up" in cmd for cmd in self.commands))
                deploy.ensure_install(self.project, False, False)
                self.resolve.assert_called_once_with("", False)
                self.assertEqual(sum("pull" in cmd for cmd in self.commands), 1)
                self.assertFalse((self.project / deploy.PUBLISHING).exists())
                with patch("builtins.print"):
                    deploy.start(self.project)

    def test_unrelated_project_with_missing_lock_is_not_a_pending_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / deploy.BASE).write_bytes(b"existing")
            with self.assertRaisesRegex(ValueError, "lacks its lock"):
                deploy.ensure_install(project, False, False)
