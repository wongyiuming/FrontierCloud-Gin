package business

import (
	"errors"
	"strings"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/sealedtree"
	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

func TestRecoveryExpectationCollectorBoundsAndNativeIdentities(t *testing.T) {
	collector := recoveryExpectationCollector{owners: make(map[string]*RecoveryOwnerExpectation), locators: make(map[string]struct{})}
	owner := strings.Repeat("1", 32)
	native := sealedtree.RecoveryMediaPlacement{ObjectID: strings.Repeat("1", 64), OwnerID: owner, Kind: "lyric", BlobID: strings.Repeat("2", 64), ReadAlias: strings.Repeat("3", 64), Bytes: 10, AliasRevoked: true, AliasRevocationOperationID: strings.Repeat("a", 32)}
	if err := collector.addNative(native); err != nil {
		t.Fatal(err)
	}
	recording := RecoveryRecordingPlacement{RecordingID: strings.Repeat("2", 32), OwnerID: owner, BlobID: strings.Repeat("4", 64), SHA256: strings.Repeat("5", 64), ReadAlias: strings.Repeat("6", 64), AliasRevision: strings.Repeat("7", 64), Descriptor: strings.Repeat("8", 64), Bytes: 12}
	if err := collector.addRecording(recording); err != nil {
		t.Fatal(err)
	}
	group := collector.owner(owner)
	if len(group.Media) != 1 || group.Media[0] != native || len(group.Recordings) != 1 {
		t.Fatal("native media or recording was not grouped")
	}
	if got := group.Recordings[0]; got.Kind != "recording" || got.ObjectID != recording.RecordingID ||
		got.OwnerID != owner || got.BlobID != recording.BlobID || got.Bytes != recording.Bytes ||
		got.NativeSHA256 != recording.SHA256 || got.ReadAlias != recording.ReadAlias ||
		got.AliasRevision != recording.AliasRevision || got.Descriptor != recording.Descriptor || got.AliasRevoked {
		t.Fatal("recording lost its physical proof fields")
	}
	// A different record/owner must not share any physical locator.
	recording.OwnerID = strings.Repeat("3", 32)
	recording.BlobID = native.ReadAlias
	recording.ReadAlias = strings.Repeat("9", 64)
	if err := collector.addRecording(recording); !errors.Is(err, errRecoveryAccounting) || collector.count != 2 {
		t.Fatal("shared native alias/blob identity accepted", err)
	}
	collector.count = recoveryExpectationLimit
	if err := collector.addRecording(recording); !errors.Is(err, store.ErrSealedTreeInventoryLimit) {
		t.Fatal("oversized native inventory accepted", err)
	}
}
