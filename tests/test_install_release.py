"""Check the installer against in-memory GitHub and OCI responses."""
import io
import json
import unittest
from unittest.mock import patch

from scripts import install_release as install
from scripts import registry_images
from tests.test_registry_images import SHA, publication_fixture


MAIN = "https://api.github.com/repos/wongyiuming/FrontierCloud-Gin/git/ref/heads/main"
RAW = f"https://raw.githubusercontent.com/wongyiuming/FrontierCloud-Gin/{SHA}"
COMPOSE = b"services: {}\n"


class InstallReleaseTests(unittest.TestCase):
    def setUp(self):
        ref = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA}}
        self.responses = {
            MAIN: (200, {}, json.dumps(ref).encode()),
            RAW + "/docker-compose.yaml": (200, {}, COMPOSE),
            RAW + "/docker-compose.storage.yaml": (200, {}, COMPOSE),
        }
        self.images = {}
        self.urls = []
        for component in ("web", "nginx"):
            name = "wongyiuming/frontiercloud-gin-" + component
            base = "https://ghcr.io/v2/" + name
            _, tag, runtime, config = publication_fixture(component)
            digest = tag[1]["Docker-Content-Digest"]
            self.images[component] = f"ghcr.io/{name}:{SHA}@{digest}"
            self.responses[base + "/manifests/" + SHA] = tag
            self.responses[base + "/manifests/" + runtime[1]["Docker-Content-Digest"]] = runtime
            self.responses[base + "/blobs/" + json.loads(runtime[2])["config"]["digest"]] = 200, {}, config

        def open_fixture(request, timeout):
            url = request if isinstance(request, str) else request.full_url
            self.urls.append(url)
            self.assertIn(url, self.responses)
            status, headers, body = self.responses[url]
            response = io.BytesIO(body)
            response.status, response.headers = status, headers
            return response

        opener = patch("urllib.request.build_opener")
        self.addCleanup(opener.stop)
        self.build = opener.start()
        self.build.return_value.open.side_effect = open_fixture

    def test_main_once_then_exact_source_and_both_verified_index_digests(self):
        self.assertEqual(install.resolve("", False), (SHA, COMPOSE, self.images))
        self.assertEqual(self.urls.count(MAIN), 1)
        self.assertIn(RAW + "/docker-compose.yaml", self.urls)
        for call in self.build.call_args_list:
            self.assertIn(registry_images.NoRedirect, call.args)

    def test_pinned_storage_skips_main_and_nginx(self):
        self.assertEqual(install.resolve(SHA, True), (SHA, COMPOSE, {"web": self.images["web"]}))
        self.assertIn(RAW + "/docker-compose.storage.yaml", self.urls)
        self.assertNotIn(MAIN, self.urls)
        self.assertFalse(any("gin-nginx" in url for url in self.urls))

    def test_reject_moving_or_partial_references_before_io(self):
        for rev in ("main", "latest", SHA[:8], "v1.0.0", SHA + "\n"):
            with self.subTest(rev=rev), self.assertRaises(ValueError):
                install.resolve(rev, False)
        self.assertFalse(self.urls)

    def test_fail_closed_on_missing_or_changed_evidence(self):
        web_config = next(url for url in self.responses if "gin-web/blobs/" in url)
        nginx = "https://ghcr.io/v2/wongyiuming/frontiercloud-gin-nginx/manifests/" + SHA
        compose = RAW + "/docker-compose.yaml"
        for url, status, body in (
            (MAIN, 200, b'{"ref":"refs/heads/dev"}'),
            (nginx, 404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'),
            (web_config, 200, b"{}"),
            (compose, 200, b" \n"),
            (compose, 200, b"x" * ((256 << 10) + 1)),
            (compose, 302, b"redirect"),
        ):
            with self.subTest(url=url, status=status), patch.dict(self.responses, {url: (status, {}, body)}):
                with self.assertRaises(ValueError):
                    install.resolve("", False)
