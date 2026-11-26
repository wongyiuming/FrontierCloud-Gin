# Current database schema

The embedded snapshot creates the currently supported schema in an empty
database. A populated SQLite database must already match the current schema
and version marker. The application does not alter an existing database to
match a different release.

To change the schema, replace the canonical snapshot and bump its generation.
Follow the [Compose rebuild procedure](../docs/compose-rebuild.md) when
deploying that release.
