//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/config"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/maintenance"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/node"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/sealedtree"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

func TestFreshEncryptedRuntime(t *testing.T) {
	for _, tc := range []struct{ role, interruption string }{
		{"Master", ""}, {"Follower", ""},
		{"Master", "fence"}, {"Follower", "identity"}, {"Master", "alias-directory"},
		{"Master", "tree"}, {"Follower", "operator-maintenance"},
	} {
		role := tc.role
		t.Run(role+"/"+tc.interruption, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			c := config.Config{
				DeploymentMode:   config.DeploymentBusiness,
				DatabaseType:     config.DatabaseSQLite,
				TLSEnabled:       true,
				DataRoot:         filepath.Join(root, "data"),
				SecretsDirectory: filepath.Join(root, "secrets"),
				AdminOrigin:      "https://master.test",
				StorageEndpoint:  "https://storage.test",
			}
			c.SQLitePath = filepath.Join(c.DataRoot, "frontiercloud.db")
			if role == "Follower" {
				c.DeploymentMode = config.DeploymentStorage
			}
			for _, path := range []string{"media", "recordings"} {
				if err := os.MkdirAll(filepath.Join(c.DataRoot, path), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(c.SecretsDirectory, 0700); err != nil {
				t.Fatal(err)
			}
			gate, err := maintenance.Open(c.DataRoot)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			var stableID string
			if tc.interruption != "" {
				enter := gate.EnterBootstrap
				if tc.interruption == "operator-maintenance" {
					enter = gate.Enter
				}
				if err := enter(ctx, func(ctx context.Context) error {
					if tc.interruption == "fence" {
						return nil
					}
					db, err := openRuntimeStore(ctx, c)
					if err != nil {
						return err
					}
					defer db.Close()
					if err = db.Initialize(ctx); err != nil {
						return err
					}
					identity, err := node.Initialize(ctx, db.Nodes(), c.SecretsDirectory)
					if err != nil {
						return err
					}
					stableID = identity.ID
					if tc.interruption == "identity" || tc.interruption == "operator-maintenance" {
						return nil
					}
					if err = identity.RecordNativeRuntime(ctx, c.DataRoot); err != nil {
						return err
					}
					_, err = db.Nodes().PromoteIdentity(ctx, store.NodePromotion{
						Role: role, Endpoint: c.AdminOrigin, Allocation: store.GiB,
					}, store.NodeAudit{Actor: "test"})
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if tc.interruption == "operator-maintenance" {
					if err := prepareFreshEncryptedRuntime(ctx, c, gate); err != nil {
						t.Fatal(err)
					}
					if runtime, err := gate.Runtime(ctx); !errors.Is(err, maintenance.ErrEnabled) {
						if runtime != nil {
							runtime.Close()
						}
						t.Fatalf("ordinary maintenance was cleared: %v", err)
					}
					return
				}
				if err := gate.Resume(ctx, func(context.Context) error { return nil }); !errors.Is(err, maintenance.ErrState) {
					t.Fatalf("operator resume opened bootstrap fence: %v", err)
				}
				if tc.interruption == "alias-directory" {
					if err := os.Mkdir(filepath.Join(c.DataRoot, "media/.opaque-aliases"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				if tc.interruption == "tree" {
					if err := prepareEmptyOwner(ctx, c, gate, stableID, role); err != nil {
						t.Fatal(err)
					}
					if err := sealedtree.PrepareEmptyMasterSQLite(ctx, c, gate, stableID); err != nil {
						t.Fatal(err)
					}
				}
			}
			for attempt := 0; attempt < 2; attempt++ {
				if err := prepareFreshEncryptedRuntime(ctx, c, gate); err != nil {
					t.Fatal(err)
				}
				db, err := openRuntimeStore(ctx, c)
				if err != nil {
					t.Fatal(err)
				}
				id, err := openRuntimeIdentity(ctx, db, c)
				if err != nil || id.Role != role || (stableID != "" && stableID != id.ID) {
					t.Fatalf("fresh identity failed on attempt %d: %v", attempt, err)
				}
				stableID = id.ID
				owner, err := openRuntimeOwner(ctx, c, db, id)
				if err != nil || owner == nil {
					t.Fatalf("missing prepared %s volume: %v", role, err)
				}
				owner.Close()
				tree, closeTree, err := openOpaqueMasterTree(ctx, db, c)
				if err != nil || (tree != nil) != (role == "Master") {
					t.Fatalf("unexpected encrypted tree for %s: %v", role, err)
				}
				if closeTree != nil {
					closeTree()
				}
				if enabled, err := gate.Enabled(); err != nil || enabled {
					t.Fatalf("bootstrap did not release maintenance: %v", err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
