package sealedtree

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/wongyiuming/FrontierCloud-Gin/migrations"
)

func TestNativePlaybackIsolatesExpiredEventCleanup(t *testing.T) {
	ctx := context.Background()
	db, tree, _ := sqliteFixture(t)
	statements, err := migrations.Statements("sqlite")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string) {
		t.Helper()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	for _, statement := range statements {
		if strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS media_playback_events ") {
			exec(statement)
			break
		}
	}
	music := Entry{ParentID: tree.rootID, ObjectID: strings.Repeat("b", 64), Kind: "directory", Name: "music"}
	album := Entry{ParentID: music.ObjectID, ObjectID: strings.Repeat("c", 64), Kind: "directory", Name: "artist"}
	for _, dir := range []Entry{music, album} {
		if err := tree.CreateDirectoryWithFacts(ctx, dir, Facts{ObjectID: dir.ObjectID}); err != nil {
			t.Fatal(err)
		}
	}
	track := Entry{ParentID: album.ObjectID, ObjectID: strings.Repeat("d", 64), Kind: "audio", Name: "song.mp3"}
	placement := fixturePlacement(t, track.ObjectID)
	placement.State = "active"
	if err := tree.CreateFile(ctx, track, placement); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.SetFacts(ctx, Facts{ObjectID: track.ObjectID}, 0); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	report := func(session string, at time.Time, score int64, counted bool) {
		t.Helper()
		result, err := tree.recordNativePlayback(ctx, "music/artist/song.mp3", track.ObjectID, session, at)
		if err != nil || result.PlayScore != score || result.Counted != counted {
			t.Fatalf("report at %v: %+v %v, want score %d counted %t", at, result, err, score, counted)
		}
	}
	events := func(want int) {
		t.Helper()
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM media_playback_events").Scan(&n); err != nil || n != want {
			t.Fatalf("event count %d %v, want %d", n, err, want)
		}
	}
	const old = "12345678-1234-1234-1234-123456789abc"
	const current = "12345678-1234-1234-1234-123456789abd"
	report(old, now.Add(-playbackEventTTL), 1, true)
	exec(`CREATE TRIGGER reject_expiry BEFORE DELETE ON media_playback_events BEGIN SELECT RAISE(ABORT,'fixture expiry'); END`)
	// A different session must be counted exactly once despite failed cleanup.
	report(current, now, 2, true)
	report(current, now, 2, false)
	events(2)
	// Replacing this session's own expired receipt is part of accounting.
	if _, err := tree.recordNativePlayback(ctx, "music/artist/song.mp3", track.ObjectID, old, now); err == nil || !strings.Contains(err.Error(), "fixture expiry") {
		t.Fatalf("required expiry did not fail: %v", err)
	}
	events(2)
	exec("DROP TRIGGER reject_expiry")
	report("12345678-1234-1234-1234-123456789abe", now.Add(29*time.Second), 3, true)
	events(3)
	report("12345678-1234-1234-1234-123456789abf", now.Add(30*time.Second), 4, true)
	events(3)

	// Nine expired receipts exceed one bounded batch. The next report can
	// drain the remainder after one second instead of waiting thirty seconds.
	now = now.Add(31 * time.Second)
	for i := 0; i < 6; i++ {
		report(fmt.Sprintf("12345678-1234-1234-1234-%012d", i), now, int64(5+i), true)
	}
	events(9)
	now = now.Add(playbackEventTTL)
	report("12345678-1234-1234-1234-123456789aba", now, 11, true)
	events(2)
	report("12345678-1234-1234-1234-123456789abb", now.Add(time.Second), 12, true)
	events(2)
}
