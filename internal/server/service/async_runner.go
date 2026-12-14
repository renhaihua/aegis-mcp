package service

import (
	"context"
	"log"
	"sync"
	"time"
)

// AsyncRunner runs detached background tasks (such as approved MCP executions)
// with bounded concurrency, per-task timeouts, panic recovery, and graceful
// shutdown waiting.
type AsyncRunner struct {
	baseCtx        context.Context
	defaultTimeout time.Duration
	sem            chan struct{}
	wg             sync.WaitGroup
}

// NewAsyncRunner constructs an AsyncRunner bound to baseCtx.
func NewAsyncRunner(baseCtx context.Context, maxConcurrency int, defaultTimeout time.Duration) *AsyncRunner {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 16
	}
	if defaultTimeout <= 0 {
		defaultTimeout = 10 * time.Minute
	}
	return &AsyncRunner{
		baseCtx:        baseCtx,
		defaultTimeout: defaultTimeout,
		sem:            make(chan struct{}, maxConcurrency),
	}
}

// Submit schedules fn to run asynchronously under the runner's base context.
func (r *AsyncRunner) Submit(name string, fn func(ctx context.Context)) {
	if fn == nil {
		return
	}
	if r == nil {
		go fn(context.Background())
		return
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[async-runner] task %q panicked: %v", name, rec)
			}
		}()
		select {
		case r.sem <- struct{}{}:
		case <-r.baseCtx.Done():
			log.Printf("[async-runner] task %q cancelled before start: %v", name, r.baseCtx.Err())
			return
		}
		defer func() { <-r.sem }()

		ctx, cancel := context.WithTimeout(r.baseCtx, r.defaultTimeout)
		defer cancel()
		fn(ctx)
	}()
}

// Wait blocks until all submitted tasks finish or ctx expires.
func (r *AsyncRunner) Wait(ctx context.Context) error {
	if r == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
