package registry

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

var (
	// ErrResourceInUse is returned when a foreign CN attempts to register an already occupied key.
	ErrResourceInUse = errors.New("resource in use")
	// ErrInvalidEntry is returned when a registry entry is missing required fields.
	ErrInvalidEntry = errors.New("invalid registry entry")
	// ErrRegistryClosed is returned when operations are attempted on a closed registry.
	ErrRegistryClosed = errors.New("registry closed")
)

// HTTPKey builds the canonical registry key for an HTTP subdomain tunnel.
func HTTPKey(subdomain string) string {
	return "http:" + subdomain
}

// TCPKey builds the canonical registry key for a TCP port tunnel.
func TCPKey(port int) string {
	return fmt.Sprintf("tcp:%d", port)
}

// Entry represents an active tunnel session registered for a resource key.
type Entry struct {
	Key            string
	SessionID      string
	CN             string
	Mode           string
	Subdomain      string
	Port           int
	Session        io.Closer
	Opener         any
	Cancel         context.CancelFunc
	ListenerCloser io.Closer
	CreatedAt      time.Time
}

// Registry tracks active tunnel entries by resource key with atomic CN-based takeover.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]Entry
	wg      sync.WaitGroup
	closed  bool
}

// New creates an initialized Registry ready for concurrent use.
func New() *Registry {
	return &Registry{
		entries: make(map[string]Entry),
	}
}

// Register stores a tunnel entry under its Key and assigns a fresh UUIDv4 SessionID.
// If the key is already held by the same CN, Register atomically replaces the existing
// entry, triggers asynchronous cleanup (Cancel and Session.Close) of the evicted session,
// and returns takeover=true along with a copy of the evicted entry.
// If the key is held by a different CN, Register returns ErrResourceInUse.
func (r *Registry) Register(entry Entry) (sessionID string, takeover bool, evicted *Entry, err error) {
	return r.RegisterWithCheck(entry, nil)
}

// RegisterWithCheck atomically validates an optional check callback against the CN's active
// tunnel count (excluding entry.Key) and registers entry under the same registry lock.
func (r *Registry) RegisterWithCheck(entry Entry, check func(activeForCN int) error) (sessionID string, takeover bool, evicted *Entry, err error) {
	if entry.Key == "" || entry.CN == "" {
		return "", false, nil, ErrInvalidEntry
	}

	sid, err := newUUIDv4()
	if err != nil {
		return "", false, nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return "", false, nil, ErrRegistryClosed
	}

	existing, ok := r.entries[entry.Key]
	if ok && existing.CN != entry.CN {
		return "", false, nil, ErrResourceInUse
	}

	if check != nil {
		activeForCN := 0
		for _, e := range r.entries {
			if e.CN == entry.CN && e.Key != entry.Key {
				activeForCN++
			}
		}
		if err := check(activeForCN); err != nil {
			return "", false, nil, err
		}
	}

	entry.SessionID = sid
	entry.CreatedAt = time.Now()

	if ok {
		prev := existing
		if entry.ListenerCloser == nil && prev.ListenerCloser != nil {
			entry.ListenerCloser = prev.ListenerCloser
		}
		r.entries[entry.Key] = entry

		r.wg.Add(1)
		go func(ev Entry) {
			defer r.wg.Done()
			if ev.Cancel != nil {
				ev.Cancel()
			}
			if ev.Session != nil {
				_ = ev.Session.Close()
			}
		}(prev)

		return entry.SessionID, true, &prev, nil
	}

	r.entries[entry.Key] = entry
	return entry.SessionID, false, nil, nil
}

// Unregister removes the entry for key only if it exists and its SessionID matches.
// Returns true if the entry was removed. If the removed entry has a ListenerCloser,
// it is closed outside the registry lock.
func (r *Registry) Unregister(key, sessionID string) bool {
	if key == "" || sessionID == "" {
		return false
	}

	r.mu.Lock()
	existing, ok := r.entries[key]
	if !ok || existing.SessionID != sessionID {
		r.mu.Unlock()
		return false
	}
	delete(r.entries, key)
	r.mu.Unlock()

	if existing.ListenerCloser != nil {
		_ = existing.ListenerCloser.Close()
	}
	return true
}

// Lookup returns a copy of the entry registered under key, if present.
func (r *Registry) Lookup(key string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	e, ok := r.entries[key]
	return e, ok
}

// CountByCN returns the number of active entries owned by cn.
func (r *Registry) CountByCN(cn string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()

	count := 0
	for _, e := range r.entries {
		if e.CN == cn {
			count++
		}
	}
	return count
}

// CountByCNExcludingKey returns the number of active entries owned by cn
// excluding excludeKey.
func (r *Registry) CountByCNExcludingKey(cn, excludeKey string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()

	count := 0
	for _, e := range r.entries {
		if e.CN == cn && e.Key != excludeKey {
			count++
		}
	}
	return count
}

// List returns a snapshot of all currently registered entries sorted by Key.
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int {
		return cmp.Compare(a.Key, b.Key)
	})
	return out
}

// Close cancels and closes all remaining entries and waits for all asynchronous
// takeover cleanups to finish before returning.
func (r *Registry) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		r.wg.Wait()
		return nil
	}
	r.closed = true

	remaining := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		remaining = append(remaining, e)
	}
	clear(r.entries)
	r.mu.Unlock()

	var errs []error
	for _, e := range remaining {
		if e.Cancel != nil {
			e.Cancel()
		}
		if e.Session != nil {
			if err := e.Session.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if e.ListenerCloser != nil {
			if err := e.ListenerCloser.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}

	r.wg.Wait()
	return errors.Join(errs...)
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
