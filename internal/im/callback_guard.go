package im

import (
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CallbackTimestampTolerance is the maximum accepted skew between the IM
// platform callback timestamp header (X-Aegis-Timestamp, Unix seconds) and
// the server clock. Anything older/newer is rejected to defeat replay.
const CallbackTimestampTolerance = 300 * time.Second

// CallbackGuard provides replay protection for inbound IM callbacks.
// It is safe for concurrent use and evicts expired nonces lazily.
type CallbackGuard struct {
	mu     sync.Mutex
	nonces map[string]time.Time
	now    func() time.Time
}

// NewCallbackGuard creates a ready-to-use guard.
func NewCallbackGuard() *CallbackGuard {
	return &CallbackGuard{
		nonces: make(map[string]time.Time),
		now:    time.Now,
	}
}

// ValidateTimestamp verifies that ts is a Unix-seconds value within the
// accepted skew window of the server clock.
func (g *CallbackGuard) ValidateTimestamp(ts string) error {
	unix, err := strconv.ParseInt(strings.TrimSpace(ts), 10, 64)
	if err != nil {
		return errors.New("invalid callback timestamp")
	}
	t := time.Unix(unix, 0)
	now := g.now()
	if now.Sub(t) > CallbackTimestampTolerance || t.Sub(now) > CallbackTimestampTolerance {
		return errors.New("stale callback timestamp")
	}
	return nil
}

// ConsumeNonce atomically records a nonce and reports whether it was unseen.
// A nonce can only be consumed once within the timestamp tolerance window.
func (g *CallbackGuard) ConsumeNonce(nonce string) bool {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now()
	for key, expires := range g.nonces {
		if now.After(expires) {
			delete(g.nonces, key)
		}
	}
	if _, seen := g.nonces[nonce]; seen {
		return false
	}
	g.nonces[nonce] = now.Add(CallbackTimestampTolerance)
	return true
}
