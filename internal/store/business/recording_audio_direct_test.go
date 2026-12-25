package business

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/protocol"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
	"github.com/wongyiuming/FrontierCloud-Gin/migrations"
	_ "modernc.org/sqlite"
)

func TestRecordingAudioDirectPlaybackUsesAcknowledgedOfflineOwner(t *testing.T) {
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(t.TempDir(), "recordings.db")))
	must(err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	statements, err := migrations.Statements("sqlite")
	must(err)
	for _, statement := range statements {
		_, err = db.ExecContext(ctx, statement)
		must(err)
	}
	repo := New(db, "sqlite")
	runtime := &SelectedUploadRuntime{repo: repo, key: bytes.Repeat([]byte{9}, 32)}
	_, err = repo.InitializeIdentity(ctx, store.NodeIdentity{ID: strings.Repeat("1", 32), Role: "Standalone", PrivateKey: "fixture", CreatedAt: 1})
	must(err)
	const publicOrigin, resourceOrigin = "https://master.test", "https://media.test"
	master, err := repo.PromoteIdentity(ctx, store.NodePromotion{Role: "Master", Endpoint: publicOrigin, Allocation: store.GiB, PhysicalFree: 10 * store.GiB}, store.NodeAudit{})
	must(err)
	must(repo.ConfigurePublicOrigin(publicOrigin))
	ingress, err := repo.PublicIngress(ctx)
	must(err)
	now := time.Now().Unix()
	rel := store.Relationship{ID: strings.Repeat("2", 32), PeerID: strings.Repeat("3", 32), Endpoint: "https://owner.test", PublicKey: strings.Repeat("A", 43), Credential: "fixture", Direction: "downstream", Mode: "Relay", State: "pending", Protocol: protocol.Version, CreatedAt: now}
	must(repo.PrepareRelationship(ctx, rel, store.NodeAudit{}))
	must(repo.ActivateRelationship(ctx, rel.ID, store.NodeAudit{}))
	var allocation store.ResourceConfiguration
	allocation.Storage.Enabled, allocation.Storage.Allocation = true, store.GiB
	must(repo.ConfigureMember(ctx, rel.PeerID, allocation, store.NodeAudit{}))
	must(repo.RecordHeartbeat(ctx, rel.ID, true, 1, map[string]any{"native_resource_origin": resourceOrigin}, now))
	policy, err := repo.ConfirmNativeTransport(ctx, rel.PeerID, "Direct", 0, store.NodeAudit{})
	must(err)
	lookup := func(access recordingAudioAccess) (recordingAudioDirectOwner, error) {
		return runtime.recordingAudioDirectOwner(ctx, db, master, ingress, rel.PeerID, access)
	}
	if _, err := lookup(recordingAudioPlayback); err == nil {
		t.Fatal("unacknowledged policy admitted playback")
	}
	must(repo.RecordNativeDirectApplication(ctx, rel.ID, policy.Revision, resourceOrigin))
	online, err := lookup(recordingAudioMutation)
	must(err)
	must(repo.RecordHeartbeat(ctx, rel.ID, false, 0, nil, now+121))
	offline, err := lookup(recordingAudioPlayback)
	must(err)
	if offline.member.Health != "offline" || offline.binding == "" || offline.binding != online.binding ||
		offline.policy.AppliedOrigin != resourceOrigin || offline.policy.EffectiveTransport != "Direct" {
		t.Fatal("offline playback lost the original owner or changed transport")
	}
	if _, err := lookup(recordingAudioMutation); err == nil {
		t.Fatal("offline playback also allowed a recording change")
	}
	_, err = repo.ConfirmNativeTransport(ctx, rel.PeerID, "Relay", policy.Revision, store.NodeAudit{})
	must(err)
	if _, err := lookup(recordingAudioPlayback); err == nil {
		t.Fatal("superseded Direct acknowledgement admitted playback")
	}
}
