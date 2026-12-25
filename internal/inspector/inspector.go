package inspector

import (
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultRingCapacity is the default maximum number of entries retained in memory.
	DefaultRingCapacity = 500
	// MaxBodyCapture is the default maximum number of bytes captured per HTTP body (64 KB).
	MaxBodyCapture = 65536
	// MaxHeaderCapture is the default maximum number of bytes captured across HTTP headers (64 KB).
	MaxHeaderCapture = 65536
	// DefaultEventBuffer is the default capacity of the non-blocking telemetry channel.
	DefaultEventBuffer = 1024
	// DefaultReplayTimeout is the timeout applied to replayed HTTP requests.
	DefaultReplayTimeout = 30 * time.Second
)

const redactedHeaderValue = "[REDACTED]"

// Entry represents a single captured L7 HTTP transaction.
type Entry struct {
	ID            uint64
	Timestamp     time.Time
	Method        string
	Host          string
	Path          string
	StatusCode    int
	Duration      time.Duration
	BytesIn       int64
	BytesOut      int64
	ReqHeaders    http.Header
	RespHeaders   http.Header
	ReqBody       []byte
	RespBody      []byte
	ReqTruncated  bool
	RespTruncated bool
	Replayed      bool
	Bypassed      bool
}

// Stats summarizes inspector capture counts, drops, and latency percentiles.
type Stats struct {
	TotalCaptured uint64
	DroppedEvents uint64
	P50           time.Duration
	P95           time.Duration
}

// RedactHeaders clones h and replaces the values of sensitive headers
// (Authorization, Proxy-Authorization, Cookie, Set-Cookie) with "[REDACTED]".
func RedactHeaders(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := h.Clone()
	for k := range out {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie":
			out[k] = []string{redactedHeaderValue}
		}
	}
	return out
}

// CapHeaders clones h up to maxBytes total key+value bytes, stopping safely if
// the budget is exceeded.
func CapHeaders(h http.Header, maxBytes int) http.Header {
	if h == nil {
		return nil
	}
	if maxBytes <= 0 {
		return make(http.Header)
	}

	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make(http.Header)
	total := 0
	for _, k := range keys {
		vals := h[k]
		if len(vals) == 0 {
			if total+len(k) > maxBytes {
				return out
			}
			out[k] = nil
			total += len(k)
			continue
		}
		for _, v := range vals {
			entryBytes := len(k) + len(v)
			if total+entryBytes > maxBytes {
				return out
			}
			out[k] = append(out[k], v)
			total += entryBytes
		}
	}
	return out
}

// ShouldBypass reports whether body capture should be bypassed for streaming
// traffic such as WebSocket upgrades or Server-Sent Events (text/event-stream).
func ShouldBypass(reqHeaders, respHeaders http.Header) bool {
	if (hasWebSocketUpgrade(reqHeaders) && hasConnectionUpgrade(reqHeaders)) || hasWebSocketUpgrade(respHeaders) {
		return true
	}
	if hasEventStreamContentType(respHeaders) {
		return true
	}
	return false
}

func hasWebSocketUpgrade(h http.Header) bool {
	for k, vals := range h {
		if !strings.EqualFold(k, "Upgrade") {
			continue
		}
		for _, v := range vals {
			if strings.EqualFold(strings.TrimSpace(v), "websocket") {
				return true
			}
		}
	}
	return false
}

func hasConnectionUpgrade(h http.Header) bool {
	for k, vals := range h {
		if !strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			for _, token := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
					return true
				}
			}
		}
	}
	return false
}

func hasEventStreamContentType(h http.Header) bool {
	for k, vals := range h {
		if !strings.EqualFold(k, "Content-Type") {
			continue
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), "text/event-stream") {
				return true
			}
		}
	}
	return false
}

// BoundedBuffer implements io.Writer, capturing up to limit bytes (default 64 KB)
// while discarding excess bytes without error and tracking total bytes written.
type BoundedBuffer struct {
	mu        sync.Mutex
	limit     int
	buf       []byte
	written   int64
	truncated bool
}

// NewBoundedBuffer creates a BoundedBuffer capped at limit bytes.
// If limit <= 0, MaxBodyCapture is used.
func NewBoundedBuffer(limit int) *BoundedBuffer {
	if limit <= 0 {
		limit = MaxBodyCapture
	}
	return &BoundedBuffer{
		limit: limit,
	}
}

// Write appends up to the remaining buffer capacity from p and discards any excess
// without returning an error so multi-writers never fail or stall.
func (b *BoundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	limit := b.limit
	if limit <= 0 {
		limit = MaxBodyCapture
	}

	n := len(p)
	b.written += int64(n)
	if n == 0 {
		return 0, nil
	}

	if len(b.buf) < limit {
		rem := limit - len(b.buf)
		if n <= rem {
			b.buf = append(b.buf, p...)
		} else {
			b.buf = append(b.buf, p[:rem]...)
			b.truncated = true
		}
	} else {
		b.truncated = true
	}
	return n, nil
}

// Bytes returns a copy of the captured bytes.
func (b *BoundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.buf) == 0 {
		return nil
	}
	out := make([]byte, len(b.buf))
	copy(out, b.buf)
	return out
}

// Truncated reports whether any written bytes exceeded the capture limit.
func (b *BoundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// Written returns the total number of bytes passed to Write.
func (b *BoundedBuffer) Written() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.written
}

// Option configures an Inspector instance.
type Option func(*inspectorConfig)

type inspectorConfig struct {
	autoStart bool
}

// WithAutoStart controls whether the background consumer goroutine starts
// immediately upon construction.
func WithAutoStart(autoStart bool) Option {
	return func(cfg *inspectorConfig) {
		cfg.autoStart = autoStart
	}
}

// Inspector stores captured L7 entries in a bounded ring buffer fed by a
// non-blocking buffered channel so the data plane never stalls.
type Inspector struct {
	ringCap int
	eventCh chan Entry
	dropped atomic.Uint64

	mu            sync.RWMutex
	ring          []Entry
	writeIdx      int
	count         int
	nextID        uint64
	totalCaptured uint64

	subMu       sync.RWMutex
	subscribers []func(Entry)

	ctrlMu   sync.Mutex
	started  bool
	paused   bool
	closed   bool
	stopCh   chan struct{}
	doneCh   chan struct{}
	pauseCh  chan chan struct{}
	resumeCh chan struct{}
	flushCh  chan chan struct{}
	wg       sync.WaitGroup
}

// New creates an Inspector with the given ring buffer and event channel capacities.
// Values <= 0 fall back to DefaultRingCapacity and DefaultEventBuffer.
func New(ringCap, eventBufCap int, opts ...Option) *Inspector {
	if ringCap <= 0 {
		ringCap = DefaultRingCapacity
	}
	if eventBufCap <= 0 {
		eventBufCap = DefaultEventBuffer
	}

	cfg := inspectorConfig{autoStart: true}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	insp := &Inspector{
		ringCap:  ringCap,
		eventCh:  make(chan Entry, eventBufCap),
		ring:     make([]Entry, ringCap),
		nextID:   1,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		pauseCh:  make(chan chan struct{}),
		resumeCh: make(chan struct{}),
		flushCh:  make(chan chan struct{}),
	}

	if cfg.autoStart {
		insp.started = true
		insp.startConsumer()
	} else {
		insp.paused = true
	}

	return insp
}

// NewPaused creates an Inspector whose consumer goroutine is initially paused.
// Call ResumeConsumer to begin draining events or Close to clean up.
func NewPaused(ringCap, eventBufCap int) *Inspector {
	return New(ringCap, eventBufCap, WithAutoStart(false))
}

func (i *Inspector) startConsumer() {
	i.wg.Add(1)
	go i.consume()
}

func (i *Inspector) consume() {
	defer i.wg.Done()
	defer close(i.doneCh)

	paused := false
	for {
		if paused {
			select {
			case <-i.stopCh:
				return
			case <-i.resumeCh:
				paused = false
			}
			continue
		}

		select {
		case <-i.stopCh:
			return
		case ack := <-i.pauseCh:
			paused = true
			close(ack)
		case ack := <-i.flushCh:
			i.drain()
			close(ack)
		case ev := <-i.eventCh:
			i.record(ev)
		}
	}
}

func (i *Inspector) drain() {
	pending := len(i.eventCh)
	for n := 0; n < pending; n++ {
		select {
		case ev := <-i.eventCh:
			i.record(ev)
		default:
			return
		}
	}
}

func (i *Inspector) record(ev Entry) {
	stored := cloneEntry(ev)
	if stored.Timestamp.IsZero() {
		stored.Timestamp = time.Now()
	}

	i.mu.Lock()
	if stored.ID == 0 {
		stored.ID = i.nextID
		i.nextID++
	} else if stored.ID >= i.nextID {
		i.nextID = stored.ID + 1
	}

	i.ring[i.writeIdx] = stored
	i.writeIdx = (i.writeIdx + 1) % i.ringCap
	if i.count < i.ringCap {
		i.count++
	}
	i.totalCaptured++
	i.mu.Unlock()

	i.subMu.RLock()
	var subs []func(Entry)
	if len(i.subscribers) > 0 {
		subs = make([]func(Entry), len(i.subscribers))
		copy(subs, i.subscribers)
	}
	i.subMu.RUnlock()

	for _, fn := range subs {
		fn(cloneEntry(stored))
	}
}

// PauseConsumer deterministically pauses event consumption. If already paused
// or closed, it is a no-op.
func (i *Inspector) PauseConsumer() {
	i.ctrlMu.Lock()
	defer i.ctrlMu.Unlock()

	if i.closed || i.paused {
		return
	}
	if !i.started {
		i.paused = true
		return
	}

	ack := make(chan struct{})
	select {
	case i.pauseCh <- ack:
	case <-i.doneCh:
		return
	}

	select {
	case <-ack:
		i.paused = true
	case <-i.doneCh:
	}
}

// ResumeConsumer resumes or starts the background consumer goroutine.
func (i *Inspector) ResumeConsumer() {
	i.ctrlMu.Lock()
	defer i.ctrlMu.Unlock()

	if i.closed || !i.paused {
		return
	}
	if !i.started {
		i.started = true
		i.paused = false
		i.startConsumer()
		return
	}

	select {
	case i.resumeCh <- struct{}{}:
		i.paused = false
	case <-i.doneCh:
	}
}

// Emit queues an Entry for asynchronous recording without blocking the caller.
// Returns false and increments DroppedEvents when the event channel is full.
func (i *Inspector) Emit(e Entry) bool {
	select {
	case i.eventCh <- e:
		return true
	default:
		i.dropped.Add(1)
		return false
	}
}

// Subscribe registers a callback invoked from the consumer goroutine whenever
// an entry is recorded.
func (i *Inspector) Subscribe(fn func(Entry)) {
	if fn == nil {
		return
	}
	i.subMu.Lock()
	defer i.subMu.Unlock()
	i.subscribers = append(i.subscribers, fn)
}

// Entries returns a thread-safe snapshot copy of all stored entries in chronological order.
func (i *Inspector) Entries() []Entry {
	i.mu.RLock()
	defer i.mu.RUnlock()

	if i.count == 0 {
		return nil
	}
	out := make([]Entry, i.count)
	start := (i.writeIdx - i.count + i.ringCap) % i.ringCap
	for idx := 0; idx < i.count; idx++ {
		pos := (start + idx) % i.ringCap
		out[idx] = cloneEntry(i.ring[pos])
	}
	return out
}

// Get returns a copy of the stored entry matching id, if present in the ring buffer.
func (i *Inspector) Get(id uint64) (Entry, bool) {
	i.mu.RLock()
	defer i.mu.RUnlock()

	for offset := 1; offset <= i.count; offset++ {
		pos := (i.writeIdx - offset + i.ringCap) % i.ringCap
		if i.ring[pos].ID == id {
			return cloneEntry(i.ring[pos]), true
		}
	}
	return Entry{}, false
}

// Clear removes all entries currently stored in the ring buffer.
func (i *Inspector) Clear() {
	i.mu.Lock()
	defer i.mu.Unlock()

	clear(i.ring)
	i.writeIdx = 0
	i.count = 0
}

// DroppedEvents returns the total number of events dropped due to channel saturation.
func (i *Inspector) DroppedEvents() uint64 {
	return i.dropped.Load()
}

// Stats returns capture totals, dropped event counts, and p50/p95 latencies
// computed over the entries currently in the ring buffer.
func (i *Inspector) Stats() Stats {
	i.mu.RLock()
	total := i.totalCaptured
	count := i.count
	var durations []time.Duration
	if count > 0 {
		durations = make([]time.Duration, count)
		start := (i.writeIdx - count + i.ringCap) % i.ringCap
		for idx := 0; idx < count; idx++ {
			pos := (start + idx) % i.ringCap
			durations[idx] = i.ring[pos].Duration
		}
	}
	i.mu.RUnlock()

	s := Stats{
		TotalCaptured: total,
		DroppedEvents: i.dropped.Load(),
	}
	if len(durations) > 0 {
		slices.Sort(durations)
		s.P50 = percentile(durations, 0.50)
		s.P95 = percentile(durations, 0.95)
	}
	return s
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(n))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

// Flush waits up to timeout for all currently queued events to be processed
// by the consumer goroutine.
func (i *Inspector) Flush(timeout time.Duration) bool {
	i.ctrlMu.Lock()
	closed := i.closed
	started := i.started
	i.ctrlMu.Unlock()

	if closed || !started {
		return len(i.eventCh) == 0
	}

	if timeout < 0 {
		timeout = 0
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	ack := make(chan struct{})
	select {
	case i.flushCh <- ack:
	case <-i.doneCh:
		return len(i.eventCh) == 0
	case <-timer.C:
		return false
	}

	select {
	case <-ack:
		return true
	case <-i.doneCh:
		return len(i.eventCh) == 0
	case <-timer.C:
		return false
	}
}

// Close stops the consumer goroutine cleanly and waits for it to exit.
// Calling Close multiple times is safe and idempotent.
func (i *Inspector) Close() error {
	i.ctrlMu.Lock()
	if i.closed {
		i.ctrlMu.Unlock()
		i.wg.Wait()
		return nil
	}
	i.closed = true
	started := i.started
	close(i.stopCh)
	if !started {
		close(i.doneCh)
	}
	i.ctrlMu.Unlock()

	i.wg.Wait()
	return nil
}

func cloneEntry(e Entry) Entry {
	out := e
	if e.ReqHeaders != nil {
		out.ReqHeaders = e.ReqHeaders.Clone()
	}
	if e.RespHeaders != nil {
		out.RespHeaders = e.RespHeaders.Clone()
	}
	if e.ReqBody != nil {
		out.ReqBody = make([]byte, len(e.ReqBody))
		copy(out.ReqBody, e.ReqBody)
	}
	if e.RespBody != nil {
		out.RespBody = make([]byte, len(e.RespBody))
		copy(out.RespBody, e.RespBody)
	}
	return out
}
