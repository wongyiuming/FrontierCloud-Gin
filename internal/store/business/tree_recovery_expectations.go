package business

import (
	"context"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/sealedtree"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/vault"
)

const recoveryExpectationLimit = 25000

// RecoveryOwnerExpectation contains private Master placement metadata. The
// records include opaque locators
// and must be used only by trusted recovery code, never logged or serialized.
type RecoveryOwnerExpectation struct {
	RecoveryOwnerAccounting
	Media      []sealedtree.RecoveryMediaPlacement `json:"-"`
	Recordings []sealedtree.RecoveryMediaPlacement `json:"-"`
}

// RecoveryExpectations is a provisional Master view under the caller's Owner
// and tree leases. Keep both leases through the dependent physical checks.
type RecoveryExpectations struct {
	Accounting RecoveryAccounting
	Owners     []RecoveryOwnerExpectation
}

// BuildRecoveryExpectations collects the native placements
// while reconciling their accounting. No bytes or provider credentials are
// read. A later verifier must establish physical evidence before using them.
func (r *Repository) BuildRecoveryExpectations(ctx context.Context, owner store.OwnerControlLease, tree *sealedtree.SQLStore, lease *sealedtree.TreeLease, key []byte, nodeVault *vault.Vault) (RecoveryExpectations, error) {
	var empty RecoveryExpectations
	collector := recoveryExpectationCollector{
		owners:   make(map[string]*RecoveryOwnerExpectation),
		locators: make(map[string]struct{}),
	}
	accounting, err := r.verifyRecoveryAccounting(ctx, owner, tree, lease, key, nodeVault, collector.addNative, collector.addRecording)
	if err != nil {
		return empty, err
	}
	result := RecoveryExpectations{Accounting: accounting, Owners: make([]RecoveryOwnerExpectation, 0, len(accounting.Owners))}
	for _, charge := range accounting.Owners {
		group := collector.owner(charge.ID)
		if int64(len(group.Media)+len(group.Recordings)) != charge.Objects {
			return empty, errRecoveryAccounting
		}
		group.RecoveryOwnerAccounting = charge
		result.Owners = append(result.Owners, *group)
	}
	if err = lease.Check(ctx); err != nil {
		return empty, err
	}
	if err = owner.Check(ctx); err != nil {
		return empty, err
	}
	return result, nil
}

type recoveryExpectationCollector struct {
	owners   map[string]*RecoveryOwnerExpectation
	locators map[string]struct{}
	count    int
}

func (c *recoveryExpectationCollector) owner(id string) *RecoveryOwnerExpectation {
	group := c.owners[id]
	if group == nil {
		group = &RecoveryOwnerExpectation{}
		c.owners[id] = group
	}
	return group
}

func (c *recoveryExpectationCollector) addRecording(item RecoveryRecordingPlacement) error {
	return c.addNative(sealedtree.RecoveryMediaPlacement{
		ObjectID: item.RecordingID, Kind: "recording", OwnerID: item.OwnerID, BlobID: item.BlobID, Bytes: item.Bytes,
		NativeSHA256: item.SHA256, ReadAlias: item.ReadAlias, AliasRevision: item.AliasRevision, Descriptor: item.Descriptor,
	})
}

func (c *recoveryExpectationCollector) addNative(item sealedtree.RecoveryMediaPlacement) error {
	if c.count >= recoveryExpectationLimit {
		return store.ErrSealedTreeInventoryLimit
	}
	if item.BlobID == "" || item.ReadAlias == "" || item.BlobID == item.ReadAlias {
		return errRecoveryAccounting
	}
	for _, locator := range []string{item.BlobID, item.ReadAlias} {
		if _, exists := c.locators[locator]; exists {
			return errRecoveryAccounting
		}
	}
	c.locators[item.BlobID] = struct{}{}
	c.locators[item.ReadAlias] = struct{}{}
	c.count++
	group := c.owner(item.OwnerID)
	if item.Kind == "recording" {
		group.Recordings = append(group.Recordings, item)
	} else {
		group.Media = append(group.Media, item)
	}
	return nil
}
