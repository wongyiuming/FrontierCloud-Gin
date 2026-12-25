"""Resolve a fresh install to one published revision without changing the host."""
from __future__ import annotations

import http.client
import re
import urllib.request

from scripts import registry_images


REPOSITORY = "wongyiuming/FrontierCloud-Gin"
MAIN_REF = f"https://api.github.com/repos/{REPOSITORY}/git/ref/heads/main"
RAW = f"https://raw.githubusercontent.com/{REPOSITORY}"


def _read(url: str, limit: int) -> bytes:
    opener = urllib.request.build_opener(registry_images.NoRedirect)
    with opener.open(url, timeout=15) as response:
        data = response.read(limit + 1)
        if response.status != 200 or not data.strip() or len(data) > limit:
            raise ValueError("Invalid GitHub release response")
    return data


def _main_revision() -> str:
    ref = registry_images.strict_json(_read(MAIN_REF, 16 << 10))
    if not isinstance(ref, dict) or ref.get("ref") != "refs/heads/main":
        raise ValueError("Unexpected GitHub branch")
    obj = ref.get("object")
    if not isinstance(obj, dict) or obj.get("type") != "commit":
        raise ValueError("Expected a main commit")
    return obj.get("sha", "")


def resolve(revision: str, storage: bool) -> tuple[str, bytes, dict[str, str]]:
    """Read main at most once, then use only that commit for GitHub and GHCR."""
    try:
        if revision == "":
            revision = _main_revision()
        if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("Use an empty revision or a full lowercase commit SHA")

        images = {}
        for component in (("web",) if storage else ("web", "nginx")):
            # Compose locks the tag's top-level digest. The probe also verifies
            # the linux/amd64 manifest, config bytes and release labels.
            proof = registry_images.publication_probe(revision, component)
            name = f"ghcr.io/wongyiuming/frontiercloud-gin-{component}"
            images[component] = f"{name}:{revision}@{proof['tag_digest']}"

        filename = "docker-compose.storage.yaml" if storage else "docker-compose.yaml"
        return revision, _read(f"{RAW}/{revision}/{filename}", 256 << 10), images
    except registry_images.ImageUnavailable:
        raise ValueError(f"Required image is not published for {revision}") from None
    except (OSError, http.client.HTTPException):
        raise ValueError("Cannot retrieve release evidence from GitHub or GHCR") from None
    except (TypeError, KeyError, AttributeError, IndexError):
        raise ValueError("Malformed release evidence") from None
