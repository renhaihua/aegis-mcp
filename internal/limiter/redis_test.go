package limiter

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aegis-mcp/internal/config"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestRedisLimiter(t *testing.T, now *time.Time) (*RedisLimiter, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	server.SetTime(*now)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	l := NewRedisLimiter(client)
	l.nowFunc = func() time.Time { return *now }
	return l, server
}

func TestRedisLimiterRejectsWhenSlidingWindowRateExceeded(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, _ := newTestRedisLimiter(t, &now)
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		if d := l.Allow(ctx, 7, 2, 10); !d.Allowed {
			t.Fatalf("call %d should be allowed, got %+v", i+1, d)
		}
	}
	d := l.Allow(ctx, 7, 2, 10)
	if d.Allowed || d.Code != "rate_limit_exceeded" {
		t.Fatalf("expected rate_limit_exceeded, got %+v", d)
	}
	if d.Current != 2 || d.Limit != 2 {
		t.Fatalf("expected current=2 limit=2, got %+v", d)
	}
	if !d.ResetAt.After(now) {
		t.Fatalf("expected reset time after %s, got %s", now, d.ResetAt)
	}
}

func TestRedisLimiterAllowsAfterSlidingWindowPasses(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, server := newTestRedisLimiter(t, &now)
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		l.Allow(ctx, 7, 2, 10)
	}
	now = now.Add(61 * time.Second)
	server.FastForward(61 * time.Second)

	if d := l.Allow(ctx, 7, 2, 10); !d.Allowed {
		t.Fatalf("expected call after sliding window to be allowed, got %+v", d)
	}
}

func TestRedisLimiterRejectsUntilNextUTCDayWhenDailyBudgetExceeded(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, server := newTestRedisLimiter(t, &now)
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		l.Allow(ctx, 7, 10, 2)
	}
	if d := l.Allow(ctx, 7, 10, 2); d.Allowed || d.Code != "daily_budget_exceeded" {
		t.Fatalf("expected daily_budget_exceeded, got %+v", d)
	}

	dayEnd := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	server.FastForward(dayEnd.Sub(now))
	now = dayEnd.Add(time.Second)

	if d := l.Allow(ctx, 7, 10, 2); !d.Allowed {
		t.Fatalf("expected call on next UTC day to be allowed, got %+v", d)
	}
}

func TestRedisLimiterUsageReportsLiveCounters(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, _ := newTestRedisLimiter(t, &now)
	ctx := context.Background()

	l.Allow(ctx, 7, 5, 10)
	l.Allow(ctx, 7, 5, 10)

	got := l.Usage(7)
	if got.MinuteCount != 2 || got.DayCount != 2 {
		t.Fatalf("expected minute=2 day=2, got %+v", got)
	}
}

func TestRedisLimiterSharesCountersAcrossInstances(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	server := miniredis.RunT(t)
	server.SetTime(now)
	newClient := func() *redis.Client {
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	first := NewRedisLimiter(newClient())
	first.nowFunc = func() time.Time { return now }
	second := NewRedisLimiter(newClient())
	second.nowFunc = func() time.Time { return now }
	ctx := context.Background()

	if d := first.Allow(ctx, 7, 2, 10); !d.Allowed {
		t.Fatalf("first instance call should be allowed, got %+v", d)
	}
	if d := second.Allow(ctx, 7, 2, 10); !d.Allowed {
		t.Fatalf("second instance call should be allowed, got %+v", d)
	}
	if d := second.Allow(ctx, 7, 2, 10); d.Allowed || d.Code != "rate_limit_exceeded" {
		t.Fatalf("shared rate limit should reject third call, got %+v", d)
	}
}

func TestRedisLimiterAllowsExactlyRateUnderConcurrentRequests(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, _ := newTestRedisLimiter(t, &now)
	ctx := context.Background()
	var allowed atomic.Int64
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Allow(ctx, 99, 5, 100).Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := allowed.Load(); got != 5 {
		t.Fatalf("expected exactly 5 allowed calls, got %d", got)
	}
}

func TestRedisLimiterUsesRedisClockForSlidingWindow(t *testing.T) {
	server := miniredis.RunT(t)
	realNow := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	server.SetTime(realNow)
	newLimiter := func(appNow time.Time) *RedisLimiter {
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		l := NewRedisLimiter(client)
		l.nowFunc = func() time.Time { return appNow }
		return l
	}
	behind := newLimiter(realNow.Add(-65 * time.Second))
	current := newLimiter(realNow)
	ctx := context.Background()

	if d := behind.Allow(ctx, 77, 1, 10); !d.Allowed {
		t.Fatalf("first call should be allowed, got %+v", d)
	}
	if d := current.Allow(ctx, 77, 1, 10); d.Allowed || d.Code != "rate_limit_exceeded" {
		t.Fatalf("clockskew must not expire a fresh entry, got %+v", d)
	}
}

func TestRedisLimiterFailsClosedWhenRedisCommandFails(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	l := NewRedisLimiter(client)
	if err := client.Set(context.Background(), limiterKeyPrefix+":{7}:window", "wrong-type", 0).Err(); err != nil {
		t.Fatalf("seed conflicting key: %v", err)
	}

	d := l.Allow(context.Background(), 7, 2, 10)
	if d.Allowed || d.Code != "limiter_unavailable" {
		t.Fatalf("expected limiter_unavailable, got %+v", d)
	}
}

func TestNewLimiterDefaultsToMemory(t *testing.T) {
	l, err := New(config.LimiterSection{})
	if err != nil {
		t.Fatalf("New memory limiter failed: %v", err)
	}
	if _, ok := l.(*MemoryLimiter); !ok {
		t.Fatalf("expected *MemoryLimiter, got %T", l)
	}
}

func TestNewLimiterCreatesRedisFromConfig(t *testing.T) {
	server := miniredis.RunT(t)
	l, err := New(config.LimiterSection{Driver: "redis", RedisAddr: server.Addr()})
	if err != nil {
		t.Fatalf("New redis limiter failed: %v", err)
	}
	redisLimiter, ok := l.(*RedisLimiter)
	if !ok {
		t.Fatalf("expected *RedisLimiter, got %T", l)
	}
	t.Cleanup(func() { _ = redisLimiter.Close() })
	if d := l.Allow(context.Background(), 7, 1, 1); !d.Allowed {
		t.Fatalf("redis limiter should allow first call, got %+v", d)
	}
}

func TestNewLimiterRejectsRedisWithoutAddr(t *testing.T) {
	_, err := New(config.LimiterSection{Driver: "redis"})
	if err == nil || !strings.Contains(err.Error(), "address is required") {
		t.Fatalf("expected missing redis address error, got %v", err)
	}
}

func TestNewLimiterRejectsUnknownDriver(t *testing.T) {
	_, err := New(config.LimiterSection{Driver: "unknown"})
	if err == nil || !strings.Contains(err.Error(), "unsupported limiter driver") {
		t.Fatalf("expected unsupported driver error, got %v", err)
	}
}

func TestRedisLimiterAllowsUnlimitedWhenLimitsAreZero(t *testing.T) {
	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	l, _ := newTestRedisLimiter(t, &now)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		if d := l.Allow(ctx, 7, 0, 0); !d.Allowed {
			t.Fatalf("unlimited call %d should be allowed, got %+v", i+1, d)
		}
	}
}
