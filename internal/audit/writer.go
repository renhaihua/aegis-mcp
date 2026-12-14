package audit

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Sink persists batches of audit records (e.g. GORM batch insert).
type Sink[T any] func(batch []T) error

// AsyncWriter buffers high-frequency audit records and flushes them in batches
// so SQLite write locks never block MCP gateway forwarding.
type AsyncWriter[T any] struct {
	ch        chan T
	batchSize int
	interval  time.Duration
	sink      Sink[T]
	wg        sync.WaitGroup
	once      sync.Once

	mu           sync.RWMutex
	closed       bool
	fallbackFile string
	dropped      atomic.Int64
}

func NewAsyncWriter[T any](bufferSize, batchSize int, flushInterval time.Duration, sink Sink[T]) *AsyncWriter[T] {
	if bufferSize <= 0 {
		bufferSize = 1024
	}
	if batchSize <= 0 {
		batchSize = 50
	}
	if flushInterval <= 0 {
		flushInterval = 500 * time.Millisecond
	}
	w := &AsyncWriter[T]{
		ch:        make(chan T, bufferSize),
		batchSize: batchSize,
		interval:  flushInterval,
		sink:      sink,
	}
	w.wg.Add(1)
	go w.loop()
	return w
}

// Enqueue attempts a non-blocking write into the audit buffer. It is safe to
// call concurrently with Close: a record enqueued after shutdown is counted as
// dropped instead of panicking on a closed channel.
func (w *AsyncWriter[T]) Enqueue(item T) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.dropped.Add(1)
		return false
	}
	select {
	case w.ch <- item:
		return true
	default:
		w.dropped.Add(1)
		log.Printf("[audit] async buffer full, dropping record (dropped=%d)", w.dropped.Load())
		return false
	}
}

// SetFallbackFile configures a JSONL file that receives records when the sink
// keeps failing, so audit evidence is not silently lost.
func (w *AsyncWriter[T]) SetFallbackFile(path string) { w.fallbackFile = path }

// Dropped returns the number of records that could not be persisted.
func (w *AsyncWriter[T]) Dropped() int64 { return w.dropped.Load() }

func (w *AsyncWriter[T]) Close() {
	w.once.Do(func() {
		w.mu.Lock()
		w.closed = true
		close(w.ch)
		w.mu.Unlock()
		w.wg.Wait()
	})
}

func (w *AsyncWriter[T]) persistFallback(batch []T, cause error) {
	if w.fallbackFile == "" {
		w.dropped.Add(int64(len(batch)))
		return
	}
	f, err := os.OpenFile(w.fallbackFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		log.Printf("[audit] open fallback file: %v", err)
		w.dropped.Add(int64(len(batch)))
		return
	}
	defer f.Close()
	for _, item := range batch {
		raw, err := json.Marshal(item)
		if err != nil {
			w.dropped.Add(1)
			continue
		}
		line := fmt.Sprintf("{\"fallback_error\":%q,\"record\":%s}\n", cause.Error(), raw)
		if _, err := f.WriteString(line); err != nil {
			w.dropped.Add(1)
		}
	}
}

func (w *AsyncWriter[T]) loop() {
	defer w.wg.Done()
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	batch := make([]T, 0, w.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if w.sink != nil {
			var err error
			for attempt := 0; attempt < 3; attempt++ {
				if err = w.sink(batch); err == nil {
					break
				}
				time.Sleep(time.Duration(attempt+1) * 50 * time.Millisecond)
			}
			if err != nil {
				log.Printf("[audit] flush batch (%d records) failed: %v", len(batch), err)
				w.persistFallback(batch, err)
			}
		}
		batch = batch[:0]
	}

	for {
		select {
		case item, ok := <-w.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, item)
			if len(batch) >= w.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}
