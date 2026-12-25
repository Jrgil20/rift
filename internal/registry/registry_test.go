package registry

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type spyCloser struct {
	closedCount atomic.Int32
	closedCh    chan struct{}
	closeOnce   sync.Once
	blockCh     chan struct{}
	err         error
}

func newSpyCloser() *spyCloser {
	return &spyCloser{
		closedCh: make(chan struct{}),
	}
}

func (s *spyCloser) Close() error {
	if s.blockCh != nil {
		<-s.blockCh
	}
	s.closedCount.Add(1)
	s.closeOnce.Do(func() {
		close(s.closedCh)
	})
	return s.err
}

var uuidV4Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestKeyConstructors(t *testing.T) {
	if got := HTTPKey("api"); got != "http:api" {
		t.Fatalf("HTTPKey(%q) = %q, want %q", "api", got, "http:api")
	}
	if got := TCPKey(9000); got != "tcp:9000" {
		t.Fatalf("TCPKey(9000) = %q, want %q", got, "tcp:9000")
	}
}

func TestRegisterValidationAndBasicLifecycle(t *testing.T) {
	reg := New()
	defer func() {
		if err := reg.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	// Invalid entries.
	if _, _, _, err := reg.Register(Entry{CN: "client-a"}); !errors.Is(err, ErrInvalidEntry) {
		t.Fatalf("empty Key error = %v, want %v", err, ErrInvalidEntry)
	}
	if _, _, _, err := reg.Register(Entry{Key: HTTPKey("app")}); !errors.Is(err, ErrInvalidEntry) {
		t.Fatalf("empty CN error = %v, want %v", err, ErrInvalidEntry)
	}

	s1 := newSpyCloser()
	l1 := newSpyCloser()
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	sid1, takeover, evicted, err := reg.Register(Entry{
		Key:            HTTPKey("app1"),
		CN:             "client-a",
		Mode:           "http",
		Subdomain:      "app1",
		Session:        s1,
		Opener:         "opener-1",
		Cancel:         cancel1,
		ListenerCloser: l1,
	})
	if err != nil {
		t.Fatalf("Register(app1) unexpected error = %v", err)
	}
	if takeover || evicted != nil {
		t.Fatalf("Register(app1) takeover=%v evicted=%v, want false/nil", takeover, evicted)
	}
	if !uuidV4Pattern.MatchString(sid1) {
		t.Fatalf("sid1 = %q, does not match UUIDv4 format", sid1)
	}

	// Second entry for same CN on another key.
	s2 := newSpyCloser()
	sid2, takeover, _, err := reg.Register(Entry{
		Key:     TCPKey(9001),
		CN:      "client-a",
		Mode:    "tcp",
		Port:    9001,
		Session: s2,
	})
	if err != nil || takeover {
		t.Fatalf("Register(tcp:9001) err=%v takeover=%v", err, takeover)
	}

	// Lookup and counts.
	got, ok := reg.Lookup(HTTPKey("app1"))
	if !ok {
		t.Fatal("Lookup(http:app1) = false, want true")
	}
	if got.SessionID != sid1 || got.CN != "client-a" || got.Opener != "opener-1" || got.CreatedAt.IsZero() {
		t.Fatalf("Lookup(http:app1) returned unexpected entry: %+v", got)
	}

	if c := reg.CountByCN("client-a"); c != 2 {
		t.Fatalf("CountByCN(client-a) = %d, want 2", c)
	}
	if c := reg.CountByCNExcludingKey("client-a", HTTPKey("app1")); c != 1 {
		t.Fatalf("CountByCNExcludingKey(client-a, http:app1) = %d, want 1", c)
	}
	if c := reg.CountByCNExcludingKey("client-a", "http:nonexistent"); c != 2 {
		t.Fatalf("CountByCNExcludingKey(client-a, nonexistent) = %d, want 2", c)
	}
	if list := reg.List(); len(list) != 2 {
		t.Fatalf("len(List()) = %d, want 2", len(list))
	}

	// Unregister with wrong session ID must fail and leave entry intact.
	if reg.Unregister(HTTPKey("app1"), "wrong-id") {
		t.Fatal("Unregister with wrong session ID returned true, want false")
	}
	if _, ok := reg.Lookup(HTTPKey("app1")); !ok {
		t.Fatal("entry was deleted despite wrong session ID")
	}
	if l1.closedCount.Load() != 0 {
		t.Fatalf("ListenerCloser closed prematurely: %d", l1.closedCount.Load())
	}

	// Unregister with matching session ID removes entry and closes ListenerCloser.
	if !reg.Unregister(HTTPKey("app1"), sid1) {
		t.Fatal("Unregister with valid session ID returned false, want true")
	}
	if _, ok := reg.Lookup(HTTPKey("app1")); ok {
		t.Fatal("entry still present after valid Unregister")
	}
	if l1.closedCount.Load() != 1 {
		t.Fatalf("ListenerCloser closed count = %d, want 1", l1.closedCount.Load())
	}
	// Duplicate Unregister returns false.
	if reg.Unregister(HTTPKey("app1"), sid1) {
		t.Fatal("second Unregister returned true, want false")
	}

	// Ensure ctx1 wasn't canceled by normal Unregister.
	select {
	case <-ctx1.Done():
		t.Fatal("ctx1 canceled unexpectedly on normal Unregister")
	default:
	}

	// Unregister second entry.
	if !reg.Unregister(TCPKey(9001), sid2) {
		t.Fatal("Unregister(tcp:9001) returned false")
	}
	if c := reg.CountByCN("client-a"); c != 0 {
		t.Fatalf("CountByCN(client-a) = %d, want 0", c)
	}
}

func TestRegisterForeignCNCollision(t *testing.T) {
	reg := New()
	defer func() {
		if err := reg.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	key := HTTPKey("payments")
	s1 := newSpyCloser()
	sid1, _, _, err := reg.Register(Entry{
		Key:     key,
		CN:      "owner-cn",
		Mode:    "http",
		Session: s1,
	})
	if err != nil {
		t.Fatalf("initial Register error = %v", err)
	}

	s2 := newSpyCloser()
	sid2, takeover, evicted, err := reg.Register(Entry{
		Key:     key,
		CN:      "foreign-cn",
		Mode:    "http",
		Session: s2,
	})
	if !errors.Is(err, ErrResourceInUse) {
		t.Fatalf("foreign Register error = %v, want %v", err, ErrResourceInUse)
	}
	if sid2 != "" || takeover || evicted != nil {
		t.Fatalf("foreign Register returned sid=%q takeover=%v evicted=%v", sid2, takeover, evicted)
	}

	got, ok := reg.Lookup(key)
	if !ok || got.SessionID != sid1 || got.CN != "owner-cn" {
		t.Fatalf("owner entry corrupted after foreign collision: ok=%v entry=%+v", ok, got)
	}
	if s1.closedCount.Load() != 0 {
		t.Fatal("owner session was closed on rejected foreign collision")
	}
}

func TestSameCNTakeoverAndStaleUnregister(t *testing.T) {
	reg := New()
	defer func() {
		if err := reg.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	key := TCPKey(7000)
	s1 := newSpyCloser()
	l1 := newSpyCloser()
	ctx1, cancel1 := context.WithCancel(context.Background())

	sid1, takeover, evicted, err := reg.Register(Entry{
		Key:            key,
		CN:             "client-x",
		Mode:           "tcp",
		Port:           7000,
		Session:        s1,
		Cancel:         cancel1,
		ListenerCloser: l1,
	})
	if err != nil || takeover || evicted != nil {
		t.Fatalf("initial Register failed: err=%v takeover=%v evicted=%v", err, takeover, evicted)
	}

	s2 := newSpyCloser()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	sid2, takeover, evicted, err := reg.Register(Entry{
		Key:     key,
		CN:      "client-x",
		Mode:    "tcp",
		Port:    7000,
		Session: s2,
		Cancel:  cancel2,
	})
	if err != nil {
		t.Fatalf("takeover Register error = %v", err)
	}
	if !takeover {
		t.Fatal("takeover = false, want true")
	}
	if sid2 == "" || sid2 == sid1 {
		t.Fatalf("sid2 = %q, sid1 = %q; expected distinct non-empty session IDs", sid2, sid1)
	}
	if evicted == nil || evicted.SessionID != sid1 {
		t.Fatalf("evicted = %+v, want SessionID=%q", evicted, sid1)
	}

	// Old session must be canceled and closed asynchronously.
	select {
	case <-ctx1.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evicted context cancel")
	}
	select {
	case <-s1.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evicted session Close()")
	}

	// ListenerCloser must NOT be closed on takeover; it is reused.
	if l1.closedCount.Load() != 0 {
		t.Fatalf("ListenerCloser closed on takeover: count=%d", l1.closedCount.Load())
	}

	// New session context must still be active.
	select {
	case <-ctx2.Done():
		t.Fatal("new session context canceled during takeover")
	default:
	}

	// Late Unregister from old session MUST return false and NOT delete new session.
	if reg.Unregister(key, sid1) {
		t.Fatal("stale Unregister(key, oldSessionID) returned true, want false")
	}
	got, ok := reg.Lookup(key)
	if !ok || got.SessionID != sid2 {
		t.Fatalf("new session lost after stale Unregister: ok=%v got=%+v", ok, got)
	}
	if l1.closedCount.Load() != 0 {
		t.Fatalf("ListenerCloser closed after stale Unregister: count=%d", l1.closedCount.Load())
	}

	// Registry Close() cleans up active session and inherited ListenerCloser.
	if err := reg.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if s2.closedCount.Load() != 1 {
		t.Fatalf("s2 closedCount = %d, want 1", s2.closedCount.Load())
	}
	if l1.closedCount.Load() != 1 {
		t.Fatalf("inherited l1 closedCount = %d, want 1", l1.closedCount.Load())
	}
}

func TestCloseWaitsForAsyncTakeoverCleanups(t *testing.T) {
	reg := New()

	blockingSession := newSpyCloser()
	blockingSession.blockCh = make(chan struct{})

	key := HTTPKey("slow-close")
	_, _, _, err := reg.Register(Entry{
		Key:     key,
		CN:      "client-a",
		Mode:    "http",
		Session: blockingSession,
	})
	if err != nil {
		t.Fatalf("Register error = %v", err)
	}

	_, takeover, _, err := reg.Register(Entry{
		Key:     key,
		CN:      "client-a",
		Mode:    "http",
		Session: newSpyCloser(),
	})
	if err != nil || !takeover {
		t.Fatalf("takeover Register err=%v takeover=%v", err, takeover)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- reg.Close()
	}()

	// Close must still be waiting while blockingSession.Close() has not returned.
	select {
	case err := <-closeDone:
		t.Fatalf("Registry.Close() returned before async takeover cleanup finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(blockingSession.blockCh)

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Registry.Close() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Registry.Close() did not return after unblocking cleanup")
	}

	// Register after Close returns ErrRegistryClosed.
	if _, _, _, err := reg.Register(Entry{Key: HTTPKey("after"), CN: "c"}); !errors.Is(err, ErrRegistryClosed) {
		t.Fatalf("Register after Close error = %v, want %v", err, ErrRegistryClosed)
	}
	// Idempotent second Close.
	if err := reg.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestConcurrentTakeoverAndForeignCollisionStress(t *testing.T) {
	reg := New()

	const numGoroutines = 50
	const iterations = 40

	type sessionRecord struct {
		key       string
		cn        string
		sessionID string
		closer    *spyCloser
		canceled  *atomic.Bool
	}

	// Keys 0..2 are contended by owner CNs (takeovers) and foreign CNs (collisions).
	keys := []string{HTTPKey("hot-0"), HTTPKey("hot-1"), TCPKey(8080)}
	ownerCNs := []string{"cn-alpha", "cn-beta", "cn-gamma"}

	var (
		mu       sync.Mutex
		records  []sessionRecord
		staleIDs = make(map[string]struct{})
	)

	var foreignRejections atomic.Int64
	var takeovers atomic.Int64
	var staleUnregisterFailures atomic.Int64

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for g := range numGoroutines {
		go func(id int) {
			defer wg.Done()
			<-start

			for iter := range iterations {
				slot := (id + iter) % len(keys)
				key := keys[slot]
				ownerCN := ownerCNs[slot]

				// Half of the goroutines use the legitimate owner CN (causing takeovers);
				// the other half alternate with a foreign CN (causing ErrResourceInUse).
				cn := ownerCN
				isForeign := id%2 == 1
				if isForeign {
					cn = fmt.Sprintf("foreign-%d", id)
				}

				closer := newSpyCloser()
				var canceled atomic.Bool
				cancel := func() {
					canceled.Store(true)
				}

				sid, takeover, evicted, err := reg.Register(Entry{
					Key:     key,
					CN:      cn,
					Mode:    "http",
					Session: closer,
					Cancel:  cancel,
				})

				if isForeign {
					// A foreign CN can only succeed if the key happens to be unoccupied at that instant.
					if errors.Is(err, ErrResourceInUse) {
						foreignRejections.Add(1)
						// Try unregistering with a bogus/stale session ID to ensure no corruption.
						if reg.Unregister(key, "bogus-session-id") {
							t.Errorf("Unregister with bogus session ID succeeded")
						}
						continue
					}
					if err != nil {
						t.Errorf("unexpected error for foreign CN: %v", err)
						continue
					}
					// If it acquired an unoccupied key, record and immediately unregister cleanly.
					mu.Lock()
					records = append(records, sessionRecord{
						key:       key,
						cn:        cn,
						sessionID: sid,
						closer:    closer,
						canceled:  &canceled,
					})
					mu.Unlock()
					reg.Unregister(key, sid)
					continue
				}

				if errors.Is(err, ErrResourceInUse) {
					// A foreign goroutine temporarily acquired an unoccupied key right before us.
					foreignRejections.Add(1)
					continue
				}
				if err != nil {
					t.Errorf("unexpected Register error for owner CN: %v", err)
					continue
				}

				mu.Lock()
				records = append(records, sessionRecord{
					key:       key,
					cn:        cn,
					sessionID: sid,
					closer:    closer,
					canceled:  &canceled,
				})
				if takeover && evicted != nil {
					takeovers.Add(1)
					staleIDs[evicted.SessionID] = struct{}{}
				}
				mu.Unlock()

				// Simulate stale cleanup race: attempt to unregister an evicted session ID.
				if takeover && evicted != nil {
					if reg.Unregister(key, evicted.SessionID) {
						t.Errorf("stale Unregister(%q, %q) returned true; must never delete newer session", key, evicted.SessionID)
					} else {
						staleUnregisterFailures.Add(1)
					}
				}

				// Periodically unregister self, or leave it for another goroutine to take over.
				if iter%5 == 0 {
					reg.Unregister(key, sid)
				}
			}
		}(g)
	}

	close(start)
	wg.Wait()

	if foreignRejections.Load() == 0 {
		t.Fatal("expected at least one ErrResourceInUse collision during stress test")
	}
	if takeovers.Load() == 0 {
		t.Fatal("expected at least one takeover during stress test")
	}
	if staleUnregisterFailures.Load() == 0 {
		t.Fatal("expected stale Unregister attempts to be rejected")
	}

	// Verify active entries in registry are not in staleIDs.
	for _, entry := range reg.List() {
		if _, isStale := staleIDs[entry.SessionID]; isStale {
			t.Fatalf("active entry %q has stale evicted session ID %q", entry.Key, entry.SessionID)
		}
	}

	if err := reg.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if len(reg.List()) != 0 {
		t.Fatalf("expected empty registry after Close(), got %d entries", len(reg.List()))
	}

	// Every evicted session must have been canceled and closed exactly once by the time Close() returns.
	mu.Lock()
	defer mu.Unlock()
	for _, rec := range records {
		if _, wasEvicted := staleIDs[rec.sessionID]; wasEvicted {
			if !rec.canceled.Load() {
				t.Errorf("evicted session %q (%s) was not canceled", rec.sessionID, rec.key)
			}
			if rec.closer.closedCount.Load() != 1 {
				t.Errorf("evicted session %q (%s) closedCount = %d, want 1", rec.sessionID, rec.key, rec.closer.closedCount.Load())
			}
		}
	}
}

func TestRegisterWithCheckConcurrentMaxTunnels(t *testing.T) {
	reg := New()
	defer func() {
		if err := reg.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	const numGoroutines = 20
	const maxTunnels = 1
	errMaxTunnels := errors.New("max tunnels exceeded")

	var (
		succeeded atomic.Int32
		rejected  atomic.Int32
		otherErr  atomic.Int32
		wg        sync.WaitGroup
	)
	start := make(chan struct{})
	wg.Add(numGoroutines)

	for i := range numGoroutines {
		go func(idx int) {
			defer wg.Done()
			<-start

			_, _, _, err := reg.RegisterWithCheck(Entry{
				Key:       HTTPKey(fmt.Sprintf("app-%d", idx)),
				CN:        "client-a",
				Mode:      "http",
				Subdomain: fmt.Sprintf("app-%d", idx),
				Session:   newSpyCloser(),
			}, func(activeForCN int) error {
				if activeForCN >= maxTunnels {
					return errMaxTunnels
				}
				return nil
			})
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, errMaxTunnels):
				rejected.Add(1)
			default:
				otherErr.Add(1)
				t.Errorf("unexpected RegisterWithCheck error: %v", err)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if got := succeeded.Load(); got != 1 {
		t.Fatalf("succeeded = %d, want 1 (zero TOCTOU bypass)", got)
	}
	if got := rejected.Load(); got != numGoroutines-1 {
		t.Fatalf("rejected = %d, want %d", got, numGoroutines-1)
	}
	if got := otherErr.Load(); got != 0 {
		t.Fatalf("unexpected errors = %d, want 0", got)
	}
	if got := reg.CountByCN("client-a"); got != 1 {
		t.Fatalf("CountByCN(client-a) = %d, want 1", got)
	}
}

func TestRegisterWithCheckTakeoverAndCollision(t *testing.T) {
	reg := New()
	defer func() {
		if err := reg.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	errQuota := errors.New("quota exceeded")
	checkMax1 := func(activeForCN int) error {
		if activeForCN >= 1 {
			return errQuota
		}
		return nil
	}

	// Register first key.
	sid1, takeover, _, err := reg.RegisterWithCheck(Entry{
		Key:     HTTPKey("api"),
		CN:      "owner",
		Mode:    "http",
		Session: newSpyCloser(),
	}, checkMax1)
	if err != nil || takeover || sid1 == "" {
		t.Fatalf("initial RegisterWithCheck failed: sid=%q takeover=%v err=%v", sid1, takeover, err)
	}

	// Foreign CN collision must return ErrResourceInUse before calling check.
	checkCalled := false
	_, _, _, err = reg.RegisterWithCheck(Entry{
		Key:     HTTPKey("api"),
		CN:      "foreign",
		Mode:    "http",
		Session: newSpyCloser(),
	}, func(int) error {
		checkCalled = true
		return errQuota
	})
	if !errors.Is(err, ErrResourceInUse) {
		t.Fatalf("foreign collision error = %v, want %v", err, ErrResourceInUse)
	}
	if checkCalled {
		t.Fatal("check callback should not be called when foreign CN collision occurs")
	}

	// Same-CN takeover of the same key sees activeForCN=0 (excluding entry.Key) and succeeds.
	sid2, takeover, evicted, err := reg.RegisterWithCheck(Entry{
		Key:     HTTPKey("api"),
		CN:      "owner",
		Mode:    "http",
		Session: newSpyCloser(),
	}, checkMax1)
	if err != nil || !takeover || evicted == nil || evicted.SessionID != sid1 || sid2 == sid1 {
		t.Fatalf("takeover RegisterWithCheck failed: sid2=%q takeover=%v evicted=%+v err=%v", sid2, takeover, evicted, err)
	}
}
