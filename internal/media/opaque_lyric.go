package media

import (
	"context"
	"strings"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/mediacrypto"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/network"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/protocol"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/sealedtree"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

type opaqueLinkedLyric struct {
	trackPath, trackBinding string
	lyric                   sealedtree.VisibleObject
}

// ResolveOpaqueLinkedLyric checks the current relation under the public
// admission and the live browser session. It grants no bytes by itself.
func (s *Service) ResolveOpaqueLinkedLyric(ctx context.Context, tree *sealedtree.SQLStore, trackID, lyricID string) (sealedtree.VisibleObject, error) {
	link, err := s.resolveOpaqueLinkedLyric(ctx, tree, trackID, lyricID)
	return link.lyric, err
}

func (s *Service) resolveOpaqueLinkedLyric(ctx context.Context, tree *sealedtree.SQLStore, trackID, lyricID string) (opaqueLinkedLyric, error) {
	var empty opaqueLinkedLyric
	if ctx == nil || lyricID == "" {
		return empty, ErrUnavailable
	}
	authority := mediacrypto.DirectSessionFromContext(ctx)
	if _, _, _, valid := authority.Values(); !valid {
		return empty, ErrUnavailable
	}
	link, err := s.describeOpaqueLinkedLyric(ctx, tree, trackID)
	if err != nil || link.lyric.Entry.ObjectID != lyricID {
		return empty, ErrUnavailable
	}
	if _, _, _, valid := authority.Values(); !valid || !network.HasActivePublicAdmission(ctx) {
		return empty, ErrUnavailable
	}
	return link, nil
}

// DescribeOpaqueLinkedLyric checks the exact track and Master-owned link
// under the admission's tree lease. It grants neither a content key nor bytes.
func (s *Service) DescribeOpaqueLinkedLyric(ctx context.Context, tree *sealedtree.SQLStore, trackID string) (string, sealedtree.VisibleObject, error) {
	link, err := s.describeOpaqueLinkedLyric(ctx, tree, trackID)
	return link.trackPath, link.lyric, err
}

func (s *Service) describeOpaqueLinkedLyric(ctx context.Context, tree *sealedtree.SQLStore, trackID string) (opaqueLinkedLyric, error) {
	var empty opaqueLinkedLyric
	if s == nil || s.repository == nil || s.pool == nil || s.nodes == nil || tree == nil || ctx == nil || trackID == "" || !network.HasActivePublicAdmission(ctx) {
		return empty, ErrUnavailable
	}
	_, peer := network.AuthenticatedIngressFromContext(ctx)
	local, localOK := network.LocalPublicIngressFromContext(ctx)
	if !peer && !localOK {
		return empty, ErrUnavailable
	}
	lease, ok := ingressTreeAuthority(ctx)
	if !ok || lease.Check(ctx) != nil {
		return empty, ErrUnavailable
	}
	release, err := s.acquire(ctx, false)
	if err != nil {
		return empty, err
	}
	defer release()
	if localOK {
		routing, ok := s.nodes.(store.ExistingIngressRepository)
		identity, e := s.IdentityState(ctx)
		if !ok || e != nil || identity.Role != "Master" {
			return empty, ErrUnavailable
		}
		current, err := routing.ExistingPublicIngress(ctx)
		if err != nil || local.NodeID != identity.ID || current.NodeID != local.NodeID || current.Generation != local.Generation || current.PublicOrigin != local.PublicOrigin {
			return empty, ErrUnavailable
		}
	}
	link, err := s.readOpaqueLinkedLyric(ctx, lease, tree, trackID)
	if err != nil || lease.Check(ctx) != nil || !network.HasActivePublicAdmission(ctx) {
		return empty, ErrUnavailable
	}
	return link, nil
}

func (s *Service) readOpaqueLinkedLyric(ctx context.Context, lease ingressTreeReader, tree *sealedtree.SQLStore, trackID string) (opaqueLinkedLyric, error) {
	var empty opaqueLinkedLyric
	// The caller holds a shared tree lease across both exact reads. Hiding
	// the track affects discovery, while the lyric still needs its own proof.
	track, err := lease.ReadListingObject(ctx, tree, trackID, true)
	entry, facts := track.Entry, track.Facts
	link := opaqueLinkedLyric{trackPath: track.Path, trackBinding: track.Placement.ReadAlias}
	p := track.Placement
	if err != nil || p.State != "active" || p.Encryption == nil || p.Encryption.Validate() != nil || p.Encryption.CiphertextSize != p.Bytes {
		return empty, ErrUnavailable
	}
	if entry.ObjectID != trackID || entry.Kind != "audio" || !strings.HasPrefix(link.trackPath, "music/") || facts.Lyric == nil {
		return empty, ErrUnavailable
	}
	lyric, err := lease.ReadVisibleObject(ctx, tree, facts.Lyric.LyricID)
	if err != nil || !strings.HasPrefix(lyric.Path, "lyrics/") || s.checkOpaqueMasterLyric(ctx, lyric) != nil ||
		tree.VerifyNativeLinkedLyricFacts(entry, facts, lyric.Entry) != nil {
		return empty, ErrUnavailable
	}
	link.lyric = lyric
	return link, nil
}

func (s *Service) checkOpaqueMasterLyric(ctx context.Context, lyric sealedtree.VisibleObject) error {
	identity, err := s.IdentityState(ctx)
	p := lyric.Placement
	if err != nil || identity.Role != "Master" || p.OwnerID != identity.ID || p.ObjectID != lyric.Entry.ObjectID || p.NativeObjectID != lyric.Entry.ObjectID || p.State != "active" || p.Bytes <= 0 || p.Encryption == nil || p.Encryption.Validate() != nil || p.Encryption.CiphertextSize != p.Bytes || p.Encryption.PlaintextSize > maxLyricBytes {
		return ErrUnavailable
	}
	return nil
}

func (link opaqueLinkedLyric) grantIdentity() (revision, descriptor string, err error) {
	p := link.lyric.Placement
	revision, err = opaqueSourceRevision(p)
	if err != nil {
		return "", "", err
	}
	descriptor, err = protocol.IngressMediaDescriptor(p.Bytes, p.Encryption)
	return revision, descriptor, err
}

func (s *Service) openOpaqueLyricGrant(ctx context.Context, tree *sealedtree.SQLStore, lease ingressTreeReader, trackBinding, lyricAlias, revision, descriptor string) (*VerifiedOpaqueBlob, error) {
	release, err := s.acquire(ctx, false)
	if err != nil {
		return nil, ErrUnavailable
	}
	track, err := lease.ReadListingObjectByAlias(ctx, tree, trackBinding, true)
	if err != nil {
		release()
		return nil, ErrUnavailable
	}
	link, err := s.readOpaqueLinkedLyric(ctx, lease, tree, track.Entry.ObjectID)
	release()
	if err != nil || link.trackBinding != trackBinding || link.lyric.Placement.ReadAlias != lyricAlias {
		return nil, ErrUnavailable
	}
	actualRevision, actualDescriptor, err := link.grantIdentity()
	if err != nil || actualRevision != revision || actualDescriptor != descriptor || lease.Check(ctx) != nil {
		return nil, ErrUnavailable
	}
	lyric := link.lyric
	reader, err := s.OpenVerifiedOpaqueBlob(ctx, lyric.Placement.BlobID, lyric.Placement.SHA256, lyric.Placement.Bytes)
	if err != nil {
		return nil, ErrUnavailable
	}
	if s.checkOpaqueMasterLyric(ctx, lyric) != nil || lease.Check(ctx) != nil {
		reader.Close()
		return nil, ErrUnavailable
	}
	return reader, nil
}

// OpenOpaqueLinkedLyric keeps the volume reader under an already admitted
// live browser session. The caller retains admission through its decision.
func (s *Service) OpenOpaqueLinkedLyric(ctx context.Context, tree *sealedtree.SQLStore, trackID, lyricID string) (*VerifiedOpaqueBlob, error) {
	lyric, err := s.ResolveOpaqueLinkedLyric(ctx, tree, trackID, lyricID)
	if err != nil {
		return nil, err
	}
	lease, ok := ingressTreeAuthority(ctx)
	if !ok {
		return nil, ErrUnavailable
	}
	reader, err := s.OpenVerifiedOpaqueBlob(ctx, lyric.Placement.BlobID, lyric.Placement.SHA256, lyric.Placement.Bytes)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, _, _, alive := mediacrypto.DirectSessionFromContext(ctx).Values(); !alive || lease.Check(ctx) != nil || !network.HasActivePublicAdmission(ctx) {
		reader.Close()
		return nil, ErrUnavailable
	}
	return reader, nil
}
