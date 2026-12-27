package media

import (
	"errors"
	"testing"

	"github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

func TestMasterCancelRetryReturnsTheSettledOutcome(t *testing.T) {
	_, db, svc := masterFixture(t)
	ctx := t.Context()
	ticket, err := svc.ReserveMasterUpload(ctx, "retry.mp3", "music/Retry", "", "primary", 10, 255, store.AdminAudit{})
	if err != nil {
		t.Fatal(err)
	}
	masterFunds(t, db, 0, 10)
	for attempt := 1; attempt <= 2; attempt++ {
		if err = svc.CancelMasterUpload(ctx, ticket.ID, store.AdminAudit{}); err != nil {
			t.Fatalf("cancel attempt %d: %v", attempt, err)
		}
		masterFunds(t, db, 0, 0)
	}
	if _, err = svc.FinalizeMasterUpload(ctx, ticket.ID, store.AdminAudit{}); !errors.Is(err, store.ErrNodeState) {
		t.Fatal("canceled upload cannot be finalized", err)
	}
}
