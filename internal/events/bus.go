package events

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// Filter selects which events a subscriber or query sees; empty fields match all.
type Filter struct {
	TargetID     string
	Source       string
	Type         string
	ConnID       string
	EngagementID int64
}

func (f Filter) match(ev ActivityEvent) bool {
	if f.TargetID != "" && f.TargetID != ev.TargetID {
		return false
	}
	if f.Source != "" && f.Source != ev.Source {
		return false
	}
	if f.Type != "" && f.Type != ev.Type {
		return false
	}
	if f.ConnID != "" && f.ConnID != ev.ConnID {
		return false
	}
	if f.EngagementID != 0 && f.EngagementID != ev.EngagementID {
		return false
	}
	return true
}

// Bus is the publish/subscribe contract for activity events.
type Bus interface {
	Publish(ev ActivityEvent)
	Subscribe(f Filter) (<-chan ActivityEvent, func())
	Recent(f Filter) []ActivityEvent
}

// Sink persists activity events.
type Sink interface {
	Persist(ctx context.Context, ev ActivityEvent) error
}

// BatchSink persists several events in one write.
type BatchSink interface {
	PersistBatch(ctx context.Context, evs []ActivityEvent) error
}

// DurablePublisher writes an event before publishing it.
type DurablePublisher interface {
	// PublishDurable writes ev through the sink at once, then publishes it.
	// If the write fails it publishes nothing and returns the error: the
	// caller decides whether the act it records may go ahead.
	PublishDurable(ctx context.Context, ev ActivityEvent) error
}

type subscriber struct {
	ch     chan ActivityEvent
	filter Filter
}

// DrainConfig configures the asynchronous persistence drain.
type DrainConfig struct {
	QueueSize     int
	BatchSize     int
	FlushInterval time.Duration
	WriteTimeout  time.Duration
}

func (c DrainConfig) withDefaults() DrainConfig {
	if c.QueueSize <= 0 {
		c.QueueSize = 2048
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 128
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = 250 * time.Millisecond
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 5 * time.Second
	}
	return c
}

// Stats are the bus counters exposed for metrics.
type Stats struct {
	Published      int64  `json:"published"`
	FanoutDropped  int64  `json:"dropped_fanout"`
	EnqueueDropped int64  `json:"dropped_sink"`
	SinkHandled    int64  `json:"sink_handled"`
	PersistFailed  int64  `json:"persist_failed"`
	DurableFailed  int64  `json:"durable_failed"`
	BatchesFlushed int64  `json:"batches_flushed"`
	QueueLen       int    `json:"queue_len"`
	QueueCap       int    `json:"queue_cap"`
	Subscribers    int    `json:"subscribers"`
	RingLen        int    `json:"ring_len"`
	LastFlush      string `json:"last_flush,omitempty"`
}

// MemBus is an in-memory bus with a bounded ring and asynchronous sink drain.
type MemBus struct {
	mu       sync.RWMutex
	subs     map[string]*subscriber
	ring     []ActivityEvent
	ringSize int
	sink     Sink
	logger   *zap.Logger

	drainCfg DrainConfig
	sinkCh   chan ActivityEvent
	stop     chan struct{}
	done     chan struct{}
	stopOnce sync.Once

	published      atomic.Int64
	fanoutDropped  atomic.Int64
	enqueueDropped atomic.Int64
	sinkHandled    atomic.Int64
	persistFailed  atomic.Int64
	durableFailed  atomic.Int64
	batchesFlushed atomic.Int64
	lastFlushNanos atomic.Int64

	gaps gaps
}

// NewMemBusWithDrain creates an in-memory bus that drains to sink asynchronously.
func NewMemBusWithDrain(sink Sink, ringSize int, cfg DrainConfig, logger *zap.Logger) *MemBus {
	return newMemBus(sink, ringSize, cfg, logger)
}

func newMemBus(sink Sink, ringSize int, cfg DrainConfig, logger *zap.Logger) *MemBus {
	if ringSize <= 0 {
		ringSize = 200
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	b := &MemBus{
		subs:     make(map[string]*subscriber),
		ring:     make([]ActivityEvent, 0, ringSize),
		ringSize: ringSize,
		sink:     sink,
		logger:   logger,
		drainCfg: cfg.withDefaults(),
	}
	if sink != nil {
		b.sinkCh = make(chan ActivityEvent, b.drainCfg.QueueSize)
		b.stop = make(chan struct{})
		b.done = make(chan struct{})
		go b.drain()
	}
	return b
}

// Publish fans ev out to matching subscribers and queues it for persistence.
func (b *MemBus) Publish(ev ActivityEvent) {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now()
	}
	b.published.Add(1)

	b.mu.Lock()
	b.ring = append(b.ring, ev)
	if len(b.ring) > b.ringSize {
		b.ring = b.ring[len(b.ring)-b.ringSize:]
	}

	for _, s := range b.subs {
		if !s.filter.match(ev) {
			continue
		}
		select {
		case s.ch <- ev:
		default:
			b.fanoutDropped.Add(1)
		}
	}
	b.mu.Unlock()

	if b.sink != nil && !ev.Persisted {
		select {
		case b.sinkCh <- ev:
		default:
			b.enqueueFull(ev)
		}
	}
}

// PublishDurable writes ev through the sink within the write timeout, then
// publishes it as persisted. A bus without a sink has nothing to write and
// publishes it as is.
func (b *MemBus) PublishDurable(ctx context.Context, ev ActivityEvent) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now()
	}
	if b.sink != nil {
		ctx, cancel := context.WithTimeout(ctx, b.drainCfg.WriteTimeout)
		defer cancel()
		if err := b.sink.Persist(ctx, ev); err != nil {
			b.durableFailed.Add(1)
			b.logger.Error("activity event not recorded", zap.String("type", ev.Type), zap.Error(err))
			return err
		}
		ev.Persisted = true
	}
	b.Publish(ev)
	return nil
}

// enqueueFull handles a full queue. An accountability event waits for room,
// up to the write timeout; telemetry is dropped. A drop is recorded as a gap.
func (b *MemBus) enqueueFull(ev ActivityEvent) {
	if IsAccountability(ev.Type) {
		wait := time.NewTimer(b.drainCfg.WriteTimeout)
		defer wait.Stop()
		select {
		case b.sinkCh <- ev:
			return
		case <-wait.C:
			b.logger.Error("accountability event dropped: the activity queue stayed full", zap.String("type", ev.Type))
		}
	}
	b.enqueueDropped.Add(1)
	b.gaps.note(GapQueueFull, 1, ev.CreatedAt, ev.CreatedAt)
}

func (b *MemBus) drain() {
	defer close(b.done)
	t := time.NewTicker(b.drainCfg.FlushInterval)
	defer t.Stop()

	batch := make([]ActivityEvent, 0, b.drainCfg.BatchSize)
	// A flush writes what was dropped since the last one first.
	flush := func() {
		pending := batch
		if g := b.gaps.take(); len(g) > 0 {
			combined := make([]ActivityEvent, 0, len(g)+len(batch))
			combined = append(combined, g...)
			combined = append(combined, batch...)
			pending = combined
		}
		if len(pending) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), b.drainCfg.WriteTimeout)
		b.persistBatch(ctx, pending)
		cancel()
		batch = batch[:0]
	}

	for {
		select {
		case ev := <-b.sinkCh:
			batch = append(batch, ev)
			if len(batch) >= b.drainCfg.BatchSize {
				flush()
			}
		case <-t.C:
			flush()
		case <-b.stop:
			for {
				select {
				case ev := <-b.sinkCh:
					batch = append(batch, ev)
					if len(batch) >= b.drainCfg.BatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (b *MemBus) persistBatch(ctx context.Context, batch []ActivityEvent) {
	if len(batch) == 0 {
		return
	}
	b.batchesFlushed.Add(1)

	if bs, ok := b.sink.(BatchSink); ok {
		if err := bs.PersistBatch(ctx, batch); err != nil {
			b.logger.Warn("activity batch persist failed; retrying per-event",
				zap.Int("batch", len(batch)), zap.Error(err))
			b.persistEach(ctx, batch)
			return
		}
		b.sinkHandled.Add(int64(len(batch)))
		b.lastFlushNanos.Store(time.Now().UnixNano())
		return
	}
	b.persistEach(ctx, batch)
}

func (b *MemBus) persistEach(ctx context.Context, batch []ActivityEvent) {
	var ok int64
	for _, ev := range batch {
		if err := b.sink.Persist(ctx, ev); err != nil {
			b.persistFailed.Add(1)
			switch {
			case ev.Type == TypeAuditGap:
				b.gaps.restore(ev)
			case IsAccountability(ev.Type):
				b.logger.Error("accountability event not recorded", zap.String("type", ev.Type), zap.Error(err))
				b.gaps.note(GapInsertFailed, 1, ev.CreatedAt, ev.CreatedAt)
			default:
				b.logger.Debug("activity sink persist failed (dropping event)", zap.String("type", ev.Type), zap.Error(err))
				b.gaps.note(GapInsertFailed, 1, ev.CreatedAt, ev.CreatedAt)
			}
			continue
		}
		ok++
	}
	if ok > 0 {
		b.sinkHandled.Add(ok)
		b.lastFlushNanos.Store(time.Now().UnixNano())
	}
}

// Close stops the drain loop and gives pending events up to timeout to flush.
func (b *MemBus) Close(timeout time.Duration) {
	if b.sink == nil {
		return
	}
	b.stopOnce.Do(func() { close(b.stop) })
	select {
	case <-b.done:
	case <-time.After(timeout):
		b.logger.Warn("activity bus close timed out; queued events may be unflushed",
			zap.Int("pending", len(b.sinkCh)))
	}
}

// Stats reports stream counters for metrics.
func (b *MemBus) Stats() Stats {
	b.mu.RLock()
	subs := len(b.subs)
	ring := len(b.ring)
	b.mu.RUnlock()

	s := Stats{
		Published:      b.published.Load(),
		FanoutDropped:  b.fanoutDropped.Load(),
		EnqueueDropped: b.enqueueDropped.Load(),
		SinkHandled:    b.sinkHandled.Load(),
		PersistFailed:  b.persistFailed.Load(),
		DurableFailed:  b.durableFailed.Load(),
		BatchesFlushed: b.batchesFlushed.Load(),
		QueueLen:       len(b.sinkCh),
		QueueCap:       cap(b.sinkCh),
		Subscribers:    subs,
		RingLen:        ring,
	}
	if ns := b.lastFlushNanos.Load(); ns > 0 {
		s.LastFlush = time.Unix(0, ns).UTC().Format(time.RFC3339Nano)
	}
	return s
}

// Subscribe returns a filtered channel of future events and its cancel func.
func (b *MemBus) Subscribe(f Filter) (<-chan ActivityEvent, func()) {
	id := uuid.NewString()
	sub := &subscriber{ch: make(chan ActivityEvent, 64), filter: f}

	b.mu.Lock()
	b.subs[id] = sub
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)

			close(sub.ch)
			b.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// Recent returns the retained events matching f, oldest first.
func (b *MemBus) Recent(f Filter) []ActivityEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ActivityEvent, 0, len(b.ring))
	for _, ev := range b.ring {
		if f.match(ev) {
			out = append(out, ev)
		}
	}
	return out
}
