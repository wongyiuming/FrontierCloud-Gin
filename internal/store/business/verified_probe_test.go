package business_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/logarchive"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/vault"
)

func TestObservationVerifiedArchiveCommit(t *testing.T) {
	db := database(t)
	ctx := context.Background()
	conn := db.(interface{ Database() *sql.DB }).Database()
	key, err := vault.New(base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := logarchive.SharedCatalog(conn, key, strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	db.Pool().(interface{ ConfigureLogArchive(*logarchive.Catalog) }).ConfigureLogArchive(catalog)
	target := logarchive.Target{MemberID: strings.Repeat("b", 32), RelationshipID: strings.Repeat("c", 32), Origin: "https://log.test"}
	if _, err := catalog.Configure(ctx, target, 0); err != nil {
		t.Fatal(err)
	}
	repo := db.Observations().(interface {
		RecordVerifiedProbe(context.Context, string, string, netip.Addr, netip.AddrPort, time.Time) error
	})
	at := time.Now()
	write := func(id string) error {
		return repo.RecordVerifiedProbe(ctx, strings.Repeat(id, 32), target.MemberID, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddrPort("198.51.100.1:12345"), at)
	}
	for range 2 {
		if err := write("ad"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec("UPDATE log_budget SET used_bytes=134217728 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := write("ac"); err == nil {
		t.Fatal("full log budget admitted receipt")
	}
	var receipts, archived, events, observations int
	err = conn.QueryRow(`SELECT COUNT(*),SUM(archived),
		(SELECT COUNT(*) FROM log_entries WHERE kind=?),
		(SELECT SUM(observation_count) FROM webrtc_verified_summary)
		FROM webrtc_verified_observations`, string(logarchive.WebRTC)).Scan(&receipts, &archived, &events, &observations)
	if err != nil || receipts != 1 || archived != 1 || events != 1 || observations != 1 {
		t.Fatalf("receipts=%d archived=%d events=%d observations=%d err=%v", receipts, archived, events, observations, err)
	}
}

func TestObservationVerifiedCommitRetry(t *testing.T) {
	db := database(t)
	repo := db.Observations().(interface {
		RecordVerifiedProbe(context.Context, string, string, netip.Addr, netip.AddrPort, time.Time) error
	})
	at := time.Now()
	conn := db.(interface{ Database() *sql.DB }).Database()
	// An old archived receipt, an equally old sole copy, and a fresh
	// archived receipt exercise each eligibility condition independently.
	for _, row := range []struct {
		age      time.Duration
		archived int
	}{
		{2 * time.Hour, 1}, {2 * time.Hour, 0}, {time.Minute, 1},
	} {
		_, err := conn.Exec("INSERT INTO webrtc_verified_observations(probe_digest,client_ip,node_id,udp_ip,udp_port,observed_at,archived) VALUES(randomblob(32),'192.0.2.2',?,'198.51.100.2',2345,?,?)", strings.Repeat("b", 32), at.Add(-row.age).UTC().Format("2006-01-02 15:04:05.000000"), row.archived)
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(port uint16) error {
		return repo.RecordVerifiedProbe(context.Background(), strings.Repeat("ad", 32), strings.Repeat("b", 32), netip.MustParseAddr("192.0.2.1"), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), port), at)
	}
	for i := 0; i < 2; i++ {
		if err := write(12345); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(23456); !errors.Is(err, store.ErrPolicy) {
		t.Fatalf("conflicting receipt: %v", err)
	}
	var n int
	var retained, archived int
	if err := conn.QueryRow("SELECT COUNT(*),SUM(archived) FROM webrtc_verified_observations WHERE udp_port=2345").Scan(&retained, &archived); err != nil || retained != 2 || archived != 1 {
		t.Fatalf("retention: rows=%d archived=%d err=%v", retained, archived, err)
	}
	if err := db.(interface{ Database() *sql.DB }).Database().QueryRow("SELECT COUNT(*) FROM webrtc_verified_observations WHERE udp_port=12345").Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows %d: %v", n, err)
	}
}
