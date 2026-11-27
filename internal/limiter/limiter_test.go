package limiter

import (
	"context"
	"testing"
	"time"
)

func TestMemoryLimiterRateAndDailyBudget(t *testing.T) {
	now := time.Date(2026, 11, 26, 10, 0, 10, 0, time.UTC)
	l := NewMemoryLimiter()
	l.nowFunc = func() time.Time { return now }

	ctx := context.Background()
	if d := l.Allow(ctx, 1, 2, 3); !d.Allowed {
		t.Fatalf("expected 1st call allowed, got %+v", d)
	}
	if d := l.Allow(ctx, 1, 2, 3); !d.Allowed {
		t.Fatalf("expected 2nd call allowed, got %+v", d)
	}
	if d := l.Allow(ctx, 1, 2, 3); d.Allowed || d.Code != "rate_limit_exceeded" {
		t.Fatalf("expected rate_limit_exceeded on 3rd call, got %+v", d)
	}

	// Advance 1 minute -> minute bucket resets, daily count is 2/3.
	now = now.Add(time.Minute)
	if d := l.Allow(ctx, 1, 2, 3); !d.Allowed {
		t.Fatalf("expected 3rd daily call allowed after minute reset, got %+v", d)
	}
	if d := l.Allow(ctx, 1, 2, 3); d.Allowed || d.Code != "daily_budget_exceeded" {
		t.Fatalf("expected daily_budget_exceeded on 4th daily call, got %+v", d)
	}
}
