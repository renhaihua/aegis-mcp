package limiter

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"aegis-mcp/internal/config"
)

func TestRedisLimiterRealIntegration(t *testing.T) {
	addr := os.Getenv("AEGIS_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("set AEGIS_TEST_REDIS_ADDR to run Redis integration test")
	}

	cfg := config.LimiterSection{Driver: "redis", RedisAddr: addr}
	firstLimiter, err := New(cfg)
	if err != nil {
		t.Fatalf("create first redis limiter: %v", err)
	}
	secondLimiter, err := New(cfg)
	if err != nil {
		t.Fatalf("create second redis limiter: %v", err)
	}
	first := firstLimiter.(*RedisLimiter)
	second := secondLimiter.(*RedisLimiter)
	t.Cleanup(func() {
		_ = first.Close()
		_ = second.Close()
	})

	ctx := context.Background()
	tokenID := uint(time.Now().UnixNano() % 100000000)
	day := time.Now().UTC().Format("2006-01-02")
	keys := []string{
		fmt.Sprintf("%s:{%d}:window", limiterKeyPrefix, tokenID),
		fmt.Sprintf("%s:{%d}:sequence", limiterKeyPrefix, tokenID),
		fmt.Sprintf("%s:{%d}:day:%s", limiterKeyPrefix, tokenID, day),
	}
	t.Cleanup(func() { _ = first.client.Del(ctx, keys...) })

	for i := 0; i < 2; i++ {
		l := first
		if i == 1 {
			l = second
		}
		if d := l.Allow(ctx, tokenID, 2, 10); !d.Allowed {
			t.Fatalf("call %d should be allowed, got %+v", i+1, d)
		}
	}
	if d := second.Allow(ctx, tokenID, 2, 10); d.Allowed || d.Code != "rate_limit_exceeded" {
		t.Fatalf("expected shared rate limit to reject third call, got %+v", d)
	}

	usage := first.Usage(tokenID)
	if usage.MinuteCount != 2 || usage.DayCount != 2 {
		t.Fatalf("expected minute=2 day=2, got %+v", usage)
	}
}
