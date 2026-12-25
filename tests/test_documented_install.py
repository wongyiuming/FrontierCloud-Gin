"""Offline checks for the README installer. Never run the pasted commands."""
import re
import subprocess
import sys
import unittest
from pathlib import Path


README = Path(__file__).resolve().parents[1] / "README.md"
# Release evidence must remain independent of the checkout's branch and tags.
REVISION = "b404ad47aaa6a0b582945643a7169aa3344f936b"
WEB = "1e8bbc3c57dbf94037e8ee453bb4da44c835b2376f84392acf7a5f3b2efa4070"
NGINX = "b04b9a98c2d7856a7278b5c4155fe58e09b1b6bdd806318aad58c1d21cf987c4"


class DocumentedInstall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = README.read_text(encoding="utf-8")
        blocks = re.findall(r"^```bash\n(.*?)^```$", text, re.MULTILINE | re.DOTALL)
        cls.default = blocks[0]
        cls.script = next(b for b in blocks if "rev=" + REVISION in b)
        if sys.platform == "linux":
            for block in blocks:
                subprocess.run(["bash", "-n"], input=block, text=True, env={}, check=True)

    def test_default_installer_and_offline_commands(self):
        script = self.default
        self.assertIn("--branch main https://github.com/wongyiuming/FrontierCloud-Gin.git source", script)
        self.assertIn(r"FRONTIERCLOUD_REVISION=\nTLS_ENABLED=true\nSERVER_NAME=%s\n", script)
        self.assertIn("direct|relay) args=(--storage)", script)
        self.assertIn('python3 source/scripts/deploy.py "${args[@]}"', script)
        self.assertNotIn("docker compose up", script)
        self.assertNotIn("--offline", script)
        readme = README.read_text(encoding="utf-8")
        self.assertIn("python3 scripts/deploy.py --prepare-offline ../kit", readme)
        self.assertIn("python3 ../kit/scripts/deploy.py --offline", readme)

    def test_v1_release_sources(self):
        self.assertEqual(re.findall(r"^\s*rev=(\S+)", self.script, re.MULTILINE), [REVISION])
        self.assertIn("https://raw.githubusercontent.com/wongyiuming/FrontierCloud-Gin/$rev", self.script)
        sources = re.findall(r"(site|direct\|relay)\)\s+file=(\S+)\s+checksum=(\S+)", self.script)
        self.assertEqual({role: (file, sha) for role, file, sha in sources}, {
            "site": ("docker-compose.yaml", "81a43e22abd261a0ec951b7b1afe795e5274002a235ebb25cd2e543fed88f5da"),
            "direct|relay": ("docker-compose.storage.yaml", "ae341541178066a874a0ec3a2e1851161a732e335eed09bb87ad748dc5ebde71"),
        })

    def test_role_settings(self):
        self.assertIn('cd "frontiercloud-$role"', self.script)
        self.assertIn(r"FRONTIERCLOUD_REVISION=%s\nTLS_ENABLED=true\nSERVER_NAME=%s\n", self.script)
        self.assertIn('"$rev" "$host" >.env', self.script)
        for role, port, suffix in (("direct", 443, ""), ("relay", 8443, ":8443")):
            line = next(line for line in self.script.splitlines() if line.strip().startswith(role + ")"))
            self.assertIn(rf"STORAGE_TRANSPORT={role}\nSTORAGE_PORT={port}\nSTORAGE_ENDPOINT=https://%s{suffix}\n", line)
            self.assertIn('"$host" >>.env', line)

    def test_verify_before_starting(self):
        image = "ghcr.io/wongyiuming/frontiercloud-gin-"
        steps = [
            'set -e', '"$base/$file" -o compose.yaml', 'compose.yaml\\n\' "$checksum" | sha256sum -c',
            "docker compose config --lock-image-digests -o compose.override.yaml",
            "docker compose config --images",
            f'grep -Fx "{image}web:$rev@sha256:{WEB}" <<<"$images"',
            "$role == site", f'grep -Fx "{image}nginx:$rev@sha256:{NGINX}" <<<"$images"',
            "docker compose pull", "docker compose up",
            # A timed exec inheriting the interactive terminal can stop on SIGTTIN.
            "docker compose exec -T web /app/frontiercloud certificate-ready </dev/null",
        ]
        previous = -1
        for step in steps:
            position = self.script.find(step)
            self.assertGreater(position, previous, f"Missing or out of order: {step}")
            previous = position
        up = next(line for line in self.script.splitlines() if "docker compose up" in line)
        self.assertIn("--pull never", up)
        self.assertIn("--no-build", up.split())
        self.assertIn("--wait", up.split())
        self.assertNotIn("docker compose -f", self.script)
