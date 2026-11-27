package audit

import (
	"log"
	"sync"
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

// Enqueue attempts a non-blocking write into the audit buffer.
func (w *AsyncWriter[T]) Enqueue(item T) bool {
	select {
	case w.ch <- item:
		return true
	default:
		log.Printf("[audit] async buffer full, dropping record")
		return false
	}
}

func (w *AsyncWriter[T]) Close() {
	w.once.Do(func() {
		close(w.ch)
		w.wg.Wait()
	})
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
			if err := w.sink(batch); err != nil {
				log.Printf("[audit] flush batch (%d records) failed: %v", len(batch), err)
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
