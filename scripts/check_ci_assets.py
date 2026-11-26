"""Verify the fixed schema and checked-in protocol assets."""
import json
import re
from pathlib import Path
import sqlite3

from check_ci_budget import check_workflows

root = Path(__file__).resolve().parents[1]
issues = check_workflows(root / ".github/workflows")
if issues:
    raise SystemExit("\n".join(issues))
for path in (root / "protocol").rglob("*.json"):
    json.loads(path.read_text(encoding="utf-8"))

schema = (root / "migrations" / "schema.go").read_text(encoding="utf-8")
generation = int(re.search(r"^const Generation = (\d+)", schema, re.M).group(1))
basename = f"{generation:04d}-schema.json"
for backend in ("sqlite", "mysql"):
    assets = root / "migrations" / backend
    assert list(assets.glob("*-schema.json")) == [assets / basename]
    document = json.loads((assets / basename).read_text(encoding="utf-8"))
    assert document["generation"] == generation
    assert all("frontiercloud_schema_migrations" not in ddl for ddl in document["statements"])
    assert all(not re.search(r"\b(?:ALTER|DROP) TABLE\b", ddl) for ddl in document["statements"])
    if backend == "sqlite":
        with sqlite3.connect(":memory:") as database:
            database.execute("PRAGMA foreign_keys = ON")
            for statement in document["statements"]:
                database.execute(statement)
            assert database.execute("PRAGMA foreign_key_check").fetchall() == []
print("Protocol JSON and fixed schema assets passed")
