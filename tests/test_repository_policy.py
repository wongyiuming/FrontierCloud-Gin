from __future__ import annotations

import re
import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
_SOURCE_TREE_AVAILABLE = all((ROOT / path).exists() for path in (
    "README.md",
    "CONTRIBUTING.md",
    "ARCHITECTURE.md",
    "Dockerfile",
    "docker-compose.yaml",
    ".github/workflows/repository-policy.yml",
))


def _plain_markdown(value: str) -> str:
    return re.sub(r"[*_`]", "", value)


@unittest.skipUnless(
    _SOURCE_TREE_AVAILABLE,
    "repository-policy contracts run against the GitHub checkout, not the runtime image",
)
class RepositoryPolicyRegressionTests(unittest.TestCase):
    def test_release_uses_actual_pr_source_branch(self):
        topology = (ROOT / ".github/workflows/repository-policy.yml").read_text()
        ci = (ROOT / ".github/workflows/docker.yml").read_text()
        self.assertNotIn("branch-creation-policy:", topology)
        self.assertIn('"$HEAD_REPO" != "$BASE_REPO"', topology)
        self.assertIn('branches: ["pre-release", "main"]', topology)
        self.assertIn('"dev->pre-release"|"pre-release->main") ;;', topology)
        self.assertIn("base === 'main' ? 'pre-release' : 'dev'", ci)
        self.assertIn('pr?.base?.ref === base && pr?.head?.ref === expected', ci)
        self.assertIn("branch: sourceBranch", ci)
        self.assertIn("run?.head_branch === sourceBranch", ci)
        self.assertIn("reviewed.data.commit.tree.sha !== commit.data.commit.tree.sha", ci)
        for name in ("ARCHITECTURE.md", "CONTRIBUTING.md"):
            self.assertIn("dev -> pre-release -> main", (ROOT / name).read_text(encoding="utf-8"))

    def test_retired_compute_and_managed_rename_are_documented(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        architecture = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        plain_architecture = _plain_markdown(architecture)
        self.assertNotIn("Storage, Compute, and Backup", readme)
        self.assertNotIn("worker APIs", readme)
        self.assertNotIn("No move API is currently provided", readme)
        self.assertIn("Compute Worker is retired", plain_architecture)
        self.assertIn("Folder rename", architecture)
        self.assertIn("lyrics/default.lrc", architecture)

    def test_auto_link_is_documented_as_non_destructive_fallback_automation(self):
        architecture = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for content in (architecture, contributing):
            self.assertIn("auto-link", content)
            self.assertIn("must never overwrite", content)
            self.assertIn("explicit", content)

    def test_upload_selects_explicit_owner_without_automatic_fallback(self):
        architecture = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn(
            "Admin media upload must explicitly select the destination storage member",
            architecture,
        )
        self.assertIn("selector starts empty", architecture)
        self.assertIn("Historical media requires **no migration**", architecture)
        self.assertIn("low-saturation badges", architecture)
        self.assertIn("never silently select another member", architecture)

    def test_media_mutation_fence_requires_single_web_process(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        compose = (ROOT / "docker-compose.yaml").read_text(encoding="utf-8")
        architecture = (ROOT / "ARCHITECTURE.md").read_text(encoding="utf-8")
        combined = dockerfile + "\n" + compose

        self.assertIn('ENTRYPOINT ["/app/frontiercloud"]', dockerfile)
        self.assertIn('CMD ["serve"]', dockerfile)
        self.assertFalse((ROOT / "Dockerfile.python").exists())
        self.assertFalse((ROOT / "docker-compose.python.yaml").exists())
        self.assertNotRegex(combined, re.compile(r"--workers(?:=|\s)", re.I))
        self.assertNotRegex(combined, re.compile(r"\bWEB_CONCURRENCY\b", re.I))
        self.assertNotRegex(combined, re.compile(r"\bgunicorn\b", re.I))
        self.assertIn("single native Go process", architecture)
        self.assertIn("distributed lock", architecture)
        self.assertIn("media mutation", architecture.lower())

    def test_wiki_is_external_and_python_is_not_a_deployment_profile(self):
        tracked = subprocess.check_output(["git", "ls-files", "--", "docs/wiki"], cwd=ROOT)
        self.assertEqual(tracked, b"")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("https://github.com/wongyiuming/FrontierCloud-Gin/wiki", readme)
        self.assertIn("/docs/wiki/", (ROOT / ".gitignore").read_text(encoding="utf-8"))
        for name in ("app", "main.py", "updater/server.py", "updater/release_evidence.py",
                     "migrations/__init__.py"):
            self.assertFalse((ROOT / name).exists(), name)
        tooling = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('include = ["scripts*", "tests*"]', tooling)
        self.assertIn("dependencies = []", tooling)
        for folder in ("scripts", "tests"):
            self.assertTrue(any((ROOT / folder).glob("*.py")))

    def test_language_neutral_routes_preserve_wire_contract_without_application_references(self):
        routes = json.loads((ROOT / "protocol/v2/http-routes.json").read_text(encoding="utf-8"))
        identities = set()
        for route in routes:
            self.assertNotIn("handler", route)
            self.assertTrue(route["path"].startswith("/"))
            for method in route["methods"]:
                identity = (method, route["path"])
                self.assertNotIn(identity, identities)
                identities.add(identity)
        self.assertIn(("GET", "/health/ready"), identities)
        self.assertIn(("POST", "/internal/v1/pair"), identities)
        self.assertIn(("GET", "/api/v1/media/stream"), identities)


if __name__ == "__main__":
    unittest.main()
