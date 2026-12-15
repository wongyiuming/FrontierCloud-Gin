package main

import (
	"context"
	"testing"
)

func TestPhysicalUploadRecoveryOnlyWithoutSealedTree(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	run := func(context.Context) { calls++ }
	runPhysicalUploadRecovery(ctx, &sealedMasterRuntime{}, run)
	if calls != 0 {
		t.Fatal("physical sweep started on sealed Master")
	}
	runPhysicalUploadRecovery(ctx, nil, run)
	cancel()
	runPhysicalUploadRecovery(ctx, nil, run)
	if calls != 1 {
		t.Fatalf("physical recovery called %d times", calls)
	}
}
