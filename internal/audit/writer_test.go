package audit

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

var errTestSink = errors.New("sink unavailable")

func TestAsyncWriterEnqueueAfterCloseDoesNotPanic(t *testing.T) {
	w := NewAsyncWriter[int](8, 4, 10*time.Millisecond, func(batch []int) error { return nil })
	w.Close()
	if w.Enqueue(1) {
		t.Fatal("enqueue after close must report false")
	}
	if got := w.Dropped(); got != 1 {
		t.Fatalf("dropped = %d, want 1", got)
	}
}

func TestAsyncWriterConcurrentCloseAndEnqueue(t *testing.T) {
	w := NewAsyncWriter[int](16, 4, 10*time.Millisecond, func(batch []int) error { return nil })
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				w.Enqueue(n*100 + j)
			}
		}(i)
	}
	go w.Close()
	wg.Wait()
}

func TestAsyncWriterFallbackFile(t *testing.T) {
	path := t.TempDir() + "/audit-fallback.jsonl"
	w := NewAsyncWriter[int](8, 4, 10*time.Millisecond, func(batch []int) error {
		return errTestSink
	})
	w.SetFallbackFile(path)
	for i := 0; i < 4; i++ {
		w.Enqueue(i)
	}
	w.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("fallback file missing: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("fallback file is empty")
	}
}
