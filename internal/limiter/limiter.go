package limiter

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Decision is returned by Limiter.Allow with structured metadata for AI Agent self-recovery.
type Decision struct {
	Allowed bool      `json:"allowed"`
	Code    string    `json:"code,omitempty"`     // rate_limit_exceeded | daily_budget_exceeded
	Limit   int       `json:"limit,omitempty"`
	Current int       `json:"current,omitempty"`
	ResetAt time.Time `json:"reset_at,omitempty"`
}

// UsageSnapshot represents current minute and daily call counts for a token.
type UsageSnapshot struct {
	MinuteCount int `json:"minute_count"`
	DayCount    int `json:"day_count"`
}

// UsageReporter is an optional interface implemented by Limiters that expose live usage counters.
type UsageReporter interface {
	Usage(tokenID uint) UsageSnapshot
}

// Limiter enforces per-minute rate limits and daily call budgets per Agent Token.
// Single-node deployments use MemoryLimiter; multi-instance deployments can plug in Redis.
type Limiter interface {
	Allow(ctx context.Context, tokenID uint, ratePerMin, dailyBudget int) Decision
}

type tokenWindow struct {
	minuteBucket int64
	minuteCount  int
	dayBucket    string
	dayCount     int
}

// MemoryLimiter is a thread-safe in-process Limiter implementation.
type MemoryLimiter struct {
	mu      sync.Mutex
	nowFunc func() time.Time
	windows map[uint]*tokenWindow
}

func NewMemoryLimiter() *MemoryLimiter {
	return &MemoryLimiter{
		nowFunc: time.Now,
		windows: make(map[uint]*tokenWindow),
	}
}

func (m *MemoryLimiter) Allow(_ context.Context, tokenID uint, ratePerMin, dailyBudget int) Decision {
	if ratePerMin <= 0 && dailyBudget <= 0 {
		return Decision{Allowed: true}
	}

	now := m.nowFunc().UTC()
	minKey := now.Unix() / 60
	dayKey := now.Format("2006-01-02")

	m.mu.Lock()
	defer m.mu.Unlock()

	w, ok := m.windows[tokenID]
	if !ok {
		w = &tokenWindow{minuteBucket: minKey, dayBucket: dayKey}
		m.windows[tokenID] = w
	}

	if w.minuteBucket != minKey {
		w.minuteBucket = minKey
		w.minuteCount = 0
	}
	if w.dayBucket != dayKey {
		w.dayBucket = dayKey
		w.dayCount = 0
	}

	if ratePerMin > 0 && w.minuteCount >= ratePerMin {
		return Decision{
			Allowed: false,
			Code:    "rate_limit_exceeded",
			Limit:   ratePerMin,
			Current: w.minuteCount,
			ResetAt: time.Unix((minKey+1)*60, 0).UTC(),
		}
	}
	if dailyBudget > 0 && w.dayCount >= dailyBudget {
		nextDay := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
		return Decision{
			Allowed: false,
			Code:    "daily_budget_exceeded",
			Limit:   dailyBudget,
			Current: w.dayCount,
			ResetAt: nextDay,
		}
	}

	w.minuteCount++
	w.dayCount++
	return Decision{Allowed: true}
}

// Usage returns the current minute and UTC-day call counts for the given tokenID.
func (m *MemoryLimiter) Usage(tokenID uint) UsageSnapshot {
	now := m.nowFunc().UTC()
	minKey := now.Unix() / 60
	dayKey := now.Format("2006-01-02")

	m.mu.Lock()
	defer m.mu.Unlock()

	w, ok := m.windows[tokenID]
	if !ok {
		return UsageSnapshot{}
	}
	snap := UsageSnapshot{}
	if w.minuteBucket == minKey {
		snap.MinuteCount = w.minuteCount
	}
	if w.dayBucket == dayKey {
		snap.DayCount = w.dayCount
	}
	return snap
}

func (d Decision) ErrorString() string {
	return fmt.Sprintf("%s: current=%d limit=%d reset_at=%s", d.Code, d.Current, d.Limit, d.ResetAt.Format(time.RFC3339))
}
