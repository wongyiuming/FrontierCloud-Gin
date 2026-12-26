package network

import (
	"net/http"
	"sync"
)

const (
	RelayReadLimit      = 4
	AudioPrefetchHeader = "X-Fc-Audio-Prefetch"
)

// ValidRelayPrefetch accepts only an optional, single scheduling hint. It
// confers no authority and is never sent to the storage owner.
func ValidRelayPrefetch(method string, headers http.Header) bool {
	values := headers.Values(AudioPrefetchHeader)
	return len(values) == 0 || method == http.MethodGet && len(values) == 1 && values[0] == "1"
}

// RelayReads bounds each relay handler independently. A speculative request
// must leave the last slot free. Check and reserve under the same lock so
// concurrent prefetches cannot both take the last available background slot.
type RelayReads struct {
	mu     sync.Mutex
	active int
}

func (r *RelayReads) TryAcquire(headers http.Header) bool {
	limit := RelayReadLimit
	if headers.Get(AudioPrefetchHeader) == "1" {
		limit--
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active >= limit {
		return false
	}
	r.active++
	return true
}

func (r *RelayReads) Release() {
	r.mu.Lock()
	r.active--
	r.mu.Unlock()
}
