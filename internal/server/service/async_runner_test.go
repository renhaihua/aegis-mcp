package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestAsyncRunnerConcurrencyPanicRecoveryAndWait(t *testing.T) {
	r := NewAsyncRunner(context.Background(), 2, 2*time.Second)

	var completed atomic.Int32
	r.Submit("panic-task", func(ctx context.Context) {
		panic("boom")
	})
	for i := 0; i < 4; i++ {
		r.Submit("ok-task", func(ctx context.Context) {
			time.Sleep(20 * time.Millisecond)
			completed.Add(1)
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.Wait(ctx); err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if completed.Load() != 4 {
		t.Fatalf("expected 4 completed tasks, got %d", completed.Load())
	}
}
