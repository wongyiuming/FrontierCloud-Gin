package network

import (
	"net/http"
	"testing"
)

func TestRelayReadsReserveForegroundSlot(t *testing.T) {
	var gate RelayReads
	prefetch := http.Header{AudioPrefetchHeader: {"1"}}
	// Hold successful reservations until every contender has been admitted
	// or rejected. A separate length check and channel send can overbook.
	results := make(chan bool, 32)
	for range cap(results) {
		go func() { results <- gate.TryAcquire(prefetch) }()
	}
	n := 0
	for range cap(results) {
		if <-results {
			n++
		}
	}
	if n != 3 || !gate.TryAcquire(nil) || gate.TryAcquire(nil) {
		t.Fatalf("reserved slot or total relay limit lost with %d prefetches", n)
	}
	for range 4 {
		gate.Release()
	}
	for range 4 {
		if !gate.TryAcquire(nil) {
			t.Fatal("foreground reads did not recover the original four slots")
		}
	}
}
