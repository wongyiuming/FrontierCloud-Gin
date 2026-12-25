package node

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/mediacrypto"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/network"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

func TestNativeTransportHeartbeatRequiresBothReadinessAndRevision(t *testing.T) {
	ctx := context.Background()
	transport := &localControl{nodes: map[string]*Service{}}
	master, md := testNode(t, "Master", "https://master.test", transport)
	follower, fd := testNode(t, "Follower", "https://follower.test", transport)
	master.ConfigureVolumes(md.Pool(), &testVolume{}, recordingRoot(t))
	follower.ConfigureVolumes(fd.Pool(), &testVolume{}, recordingRoot(t))
	transport.nodes["https://master.test"], transport.nodes["https://follower.test"] = master, follower
	pkg, err := follower.CreatePair(ctx, store.NodeAudit{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := master.ImportPair(ctx, pkg, store.NodeAudit{})
	if err != nil {
		t.Fatal(err)
	}
	if err = md.Nodes().SetRelationshipMode(ctx, id, "Direct", false, store.NodeAudit{}); err != nil {
		t.Fatal(err)
	}
	rel, err := master.repo.Relationship(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	routing := md.Nodes().(store.PublicRoutingRepository)
	if err = routing.ConfigurePublicOrigin("https://public.test"); err != nil {
		t.Fatal(err)
	}
	if _, err = routing.ConfirmNativeTransport(ctx, rel.PeerID, "Relay", 0, store.NodeAudit{}); err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		var err error
		rel, err = master.repo.Relationship(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if err = master.Tick(ctx, rel); err != nil {
			t.Fatal(err)
		}
	}
	policy := func() store.NativeTransportPolicy {
		t.Helper()
		p, err := routing.NativeTransport(ctx, rel.PeerID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	tick() // Capability discovery, with neither verifier configured.
	if p := policy(); p.AppliedTransport != "" || p.State != "blocked" || p.PeerApplicationStatus != "pending" {
		t.Fatal(p)
	}
	readinessChecks := 0
	ready := func(context.Context, store.Relationship, string) error { readinessChecks++; return nil }
	master.ConfigureNativeTransportReadiness(ready)
	tick() // Follower cannot claim readiness without its own verifier.
	if p := policy(); p.AppliedTransport != "" || p.State != "blocked" || p.PeerApplicationStatus != "failed" {
		t.Fatal(p)
	}
	rel, _ = master.repo.Relationship(ctx, id)
	if rel.Status != "online" {
		t.Fatal("blocked policy damaged heartbeat", rel.Status)
	}
	follower.ConfigureNativeTransportReadiness(ready)
	tick()
	if p := policy(); p.State != "applied" || p.PeerApplicationStatus != "applied" || p.AppliedTransport != "Relay" || p.LegacyTransport != "Direct" || p.EffectiveTransport != "Relay" {
		t.Fatal(p)
	}
	rel, _ = master.repo.Relationship(ctx, id)
	if rel.Mode != "Direct" {
		t.Fatal("relationship mode changed", rel.Mode)
	}
	ingress, err := routing.PublicIngress(ctx)
	if err != nil {
		t.Fatal(err)
	}
	readCtx, admission := network.WithPublicAdmission(ctx)
	defer admission.Abort()
	readCtx, err = network.WithLocalPublicIngress(readCtx, network.LocalPublicIngress{
		NodeID: ingress.NodeID, PublicOrigin: ingress.PublicOrigin, Generation: ingress.Generation,
	})
	if err != nil {
		t.Fatal(err)
	}
	readCtx = store.WithIngressPrerequisite(readCtx, &catalogTestPrerequisite{})
	keys, err := mediacrypto.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding := "browser:v2:" + strings.Repeat("a", 64)
	session, err := keys.NewSession(binding, base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	readCtx, err = keys.WithDirectSession(readCtx, binding, session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	master.transport = &resourceOriginControl{localControl: transport, resource: follower}
	probes := 0
	enableOpaqueProbeFixture(follower)
	follower.ConfigureOpaqueReadProbe(func(context.Context) error { probes++; return nil })
	alias, blob, revision, descriptor := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	readinessChecks = 0
	if grant, err := master.IssueOpaqueFollowerRelayCapability(readCtx, rel.ID, rel.PeerID, alias, revision, descriptor); err != nil || grant == "" || probes != 0 || readinessChecks != 0 {
		t.Fatal("Relay grant must use the acknowledged policy without probing", probes, err)
	}
	if _, err = routing.ConfirmNativeTransport(ctx, rel.PeerID, "Direct", 1, store.NodeAudit{}); err != nil {
		t.Fatal(err)
	}
	tick()
	if p := policy(); p.State != "blocked" || p.AppliedTransport != "Relay" {
		t.Fatal("Direct unexpectedly applied", p)
	}
	if _, err := master.IssueOpaqueFollowerRelayCapability(readCtx, rel.ID, rel.PeerID, alias, revision, descriptor); err == nil {
		t.Fatal("pending policy reused a previous Relay receipt")
	}
	if err = follower.ConfigureFollowerResourceOrigin("https://resource.test"); err != nil {
		t.Fatal(err)
	}
	master.transport = &resourceOriginControl{localControl: transport, resource: follower}
	for range 3 {
		tick()
		if policy().State == "applied" {
			break
		}
	}
	if p := policy(); p.State != "applied" || p.PeerApplicationStatus != "applied" ||
		p.AppliedTransport != "Direct" || p.EffectiveTransport != "Direct" || p.AppliedOrigin != "https://resource.test" {
		t.Fatal("Relay to Direct did not apply the verified resource endpoint", p)
	}
	meta, err := mediacrypto.NewMetadata(64)
	if err != nil {
		t.Fatal(err)
	}
	probes, readinessChecks = 0, 0
	if origin, grant, err := master.MediaFollowerDirectOpaqueCapability(readCtx, rel.ID, rel.PeerID, alias, blob, meta.CiphertextSize, session.ExpiresAt, descriptor, &meta); err != nil || origin != "https://resource.test" || grant == "" || probes != 0 || readinessChecks != 0 {
		t.Fatal("Direct grant must use the acknowledged policy without probing", probes, err)
	}
	follower.ConfigureOpaqueReadProbe(nil)
	if err := master.VerifyFollowerOpaqueReadiness(ctx, rel, "https://resource.test"); err == nil {
		t.Fatal("policy readiness accepted a missing reader proof")
	}
	if _, grant, err := master.MediaFollowerDirectOpaqueCapability(readCtx, rel.ID, rel.PeerID, alias, blob, meta.CiphertextSize, session.ExpiresAt, descriptor, &meta); err != nil || grant == "" {
		t.Fatal("reader outage blocked reauthorization of cached ciphertext", err)
	}
	followerRel, err := follower.repo.Relationship(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	stale := follower.acceptNativeTransportRequest(ctx, followerRel, map[string]any{"transport": "Relay", "revision": int64(0)})
	if stale["state"] != "blocked" {
		t.Fatal(stale)
	}
}
