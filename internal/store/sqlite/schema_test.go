package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/migrations"
)

func TestInitializeFixedSchema(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, change string }{
		{"same version", ""},
		{"different version", "UPDATE frontiercloud_schema SET generation=generation-1"},
		{"missing table", "DROP TABLE karaoke_users"},
		{"modified table", "ALTER TABLE karaoke_users ADD COLUMN surprise INTEGER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Open(filepath.Join(t.TempDir(), "schema.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if err := db.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			if tc.change != "" {
				if _, err := db.database.Exec(tc.change); err != nil {
					t.Fatal(err)
				}
			}
			var before, after int
			if err := db.database.QueryRow("PRAGMA schema_version").Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := db.Initialize(ctx); (err != nil) != (tc.change != "") {
				t.Fatalf("unexpected admission result: %v", err)
			}
			if err := db.database.QueryRow("PRAGMA schema_version").Scan(&after); err != nil || before != after {
				t.Fatalf("startup changed existing DDL: %d -> %d (%v)", before, after, err)
			}
			var generation int
			if err := db.database.QueryRow("SELECT generation FROM frontiercloud_schema").Scan(&generation); err != nil {
				t.Fatal(err)
			}
			expected := migrations.Generation
			if tc.name == "different version" {
				expected--
			}
			if generation != expected {
				t.Fatalf("schema version changed: %d", generation)
			}
		})
	}
}
