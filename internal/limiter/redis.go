package limiter

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"aegis-mcp/internal/config"

	"github.com/redis/go-redis/v9"
)

const (
	limiterKeyPrefix = "aegis:limiter:token"
	rateWindow       = time.Minute
)

var allowScript = redis.NewScript(`
local windowKey = KEYS[1]
local dayKey = KEYS[2]
local seqKey = KEYS[3]
local serverTime = redis.call('TIME')
local now = tonumber(serverTime[1]) * 1000 + math.floor(tonumber(serverTime[2]) / 1000)
local window = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local daily = tonumber(ARGV[3])
local dayEnd = tonumber(ARGV[4])

if rate > 0 then
  redis.call('ZREMRANGEBYSCORE', windowKey, 0, now - window)
  local count = redis.call('ZCARD', windowKey)
  if count >= rate then
    local oldest = redis.call('ZRANGE', windowKey, 0, 0, 'WITHSCORES')
    local resetAt = now + window
    if oldest[2] then
      resetAt = tonumber(oldest[2]) + window
    end
    return {0, 'rate_limit_exceeded', rate, count, resetAt}
  end
end

local dayCount = 0
if daily > 0 then
  dayCount = tonumber(redis.call('GET', dayKey) or '0')
  if dayCount >= daily then
    return {0, 'daily_budget_exceeded', daily, dayCount, dayEnd * 1000}
  end
end

if rate > 0 then
  local sequence = redis.call('INCR', seqKey)
  redis.call('ZADD', windowKey, now, tostring(now) .. '-' .. tostring(sequence))
  redis.call('PEXPIRE', windowKey, window)
  redis.call('PEXPIRE', seqKey, window)
end

if daily > 0 then
  dayCount = redis.call('INCR', dayKey)
  if redis.call('TTL', dayKey) < 0 then
    redis.call('EXPIREAT', dayKey, dayEnd)
  end
end

return {1, '', 0, 0, 0}
`)

// RedisLimiter enforces per-token limits across all aegis-server instances.
type RedisLimiter struct {
	client  redis.UniversalClient
	nowFunc func() time.Time
}

func NewRedisLimiter(client redis.UniversalClient) *RedisLimiter {
	return &RedisLimiter{client: client, nowFunc: time.Now}
}

func (l *RedisLimiter) Allow(ctx context.Context, tokenID uint, ratePerMin, dailyBudget int) Decision {
	now := l.nowFunc().UTC()
	if ratePerMin <= 0 && dailyBudget <= 0 {
		return Decision{Allowed: true}
	}

	dayEnd := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	// All keys for a token share the same hash tag ({tokenID}) so the Lua
	// script touches a single slot. Without the tag, Redis Cluster rejects the
	// EVAL with CROSSSLOT because window/day/sequence hash differently.
	result, err := allowScript.Run(ctx, l.client,
		[]string{
			tokenWindowKey(tokenID),
			tokenDayKey(tokenID, now),
			tokenSequenceKey(tokenID),
		},
		rateWindow.Milliseconds(), ratePerMin, dailyBudget, dayEnd.Unix(),
	).Result()
	if err != nil {
		return unavailableDecision(now)
	}

	values, ok := result.([]interface{})
	if !ok || len(values) < 5 {
		return unavailableDecision(now)
	}
	if scriptInt(values[0]) == 1 {
		return Decision{Allowed: true}
	}
	code, _ := values[1].(string)
	return Decision{
		Allowed: false,
		Code:    code,
		Limit:   int(scriptInt(values[2])),
		Current: int(scriptInt(values[3])),
		ResetAt: time.UnixMilli(scriptInt(values[4])).UTC(),
	}
}

func (l *RedisLimiter) Usage(tokenID uint) UsageSnapshot {
	now := l.nowFunc().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	minuteCount, err := l.client.ZCard(ctx, tokenWindowKey(tokenID)).Result()
	if err != nil {
		return UsageSnapshot{}
	}
	dayCount, err := l.client.Get(ctx, tokenDayKey(tokenID, now)).Int()
	if err != nil && !errors.Is(err, redis.Nil) {
		return UsageSnapshot{}
	}
	return UsageSnapshot{MinuteCount: int(minuteCount), DayCount: dayCount}
}

// tokenWindowKey / tokenDayKey / tokenSequenceKey all use the {tokenID} hash
// tag so they land in the same cluster slot.
func tokenWindowKey(tokenID uint) string {
	return fmt.Sprintf("%s:{%d}:window", limiterKeyPrefix, tokenID)
}

func tokenDayKey(tokenID uint, now time.Time) string {
	return fmt.Sprintf("%s:{%d}:day:%s", limiterKeyPrefix, tokenID, now.Format("2006-01-02"))
}

func tokenSequenceKey(tokenID uint) string {
	return fmt.Sprintf("%s:{%d}:sequence", limiterKeyPrefix, tokenID)
}

func (l *RedisLimiter) Close() error {
	return l.client.Close()
}

func New(cfg config.LimiterSection) (Limiter, error) {
	switch cfg.Driver {
	case "", "memory":
		return NewMemoryLimiter(), nil
	case "redis":
		if strings.TrimSpace(cfg.RedisAddr) == "" {
			return nil, fmt.Errorf("redis address is required")
		}
		if cfg.RedisDB < 0 {
			return nil, fmt.Errorf("redis db must not be negative")
		}
		client := redis.NewClient(&redis.Options{
			Addr:     cfg.RedisAddr,
			Username: cfg.RedisUsername,
			Password: cfg.RedisPassword,
			DB:       cfg.RedisDB,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.Ping(ctx).Err(); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("connect redis: %w", err)
		}
		return NewRedisLimiter(client), nil
	default:
		return nil, fmt.Errorf("unsupported limiter driver: %s", cfg.Driver)
	}
}

func unavailableDecision(now time.Time) Decision {
	return Decision{
		Allowed: false,
		Code:    "limiter_unavailable",
		ResetAt: now.Add(rateWindow),
	}
}

func scriptInt(value interface{}) int64 {
	switch n := value.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case string:
		parsed, _ := strconv.ParseInt(n, 10, 64)
		return parsed
	default:
		return 0
	}
}
