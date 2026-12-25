package tui

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Jrgil20/rift/internal/inspector"
)

func keyRune(r rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: r, Text: string(r)}
}

func keyCode(code rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code}
}

func step(t *testing.T, m Model, msg tea.Msg) (Model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	updated, ok := next.(Model)
	if !ok {
		t.Fatalf("expected Model, got %T", next)
	}
	return updated, cmd
}

func sampleEntry(id uint64, method, path string, status int, dur time.Duration) inspector.Entry {
	return inspector.Entry{
		ID:         id,
		Timestamp:  time.Unix(1700000000, 0),
		Method:     method,
		Host:       "api.localhost",
		Path:       path,
		StatusCode: status,
		Duration:   dur,
		BytesIn:    128,
		BytesOut:   256,
		ReqHeaders: http.Header{
			"X-Request-Id": []string{"req-123"},
			"Content-Type": []string{"application/json"},
		},
		RespHeaders: http.Header{
			"X-Trace-Id":   []string{"trace-456"},
			"Content-Type": []string{"application/json"},
		},
		ReqBody:  []byte(`{"hello":"world"}`),
		RespBody: []byte(`{"ok":true}`),
	}
}

func TestNavigationAndBoundsClamping(t *testing.T) {
	m := NewModel(SessionInfo{
		Status:         StatusOnline,
		PublicEndpoint: "api.localhost:8080",
		LocalAddr:      "127.0.0.1:3000",
	}, nil, nil)

	if cmd := m.Init(); cmd != nil {
		t.Fatalf("Init() returned non-nil cmd: %v", cmd)
	}

	// Navigating on empty list stays clamped at 0.
	m, _ = step(t, m, keyRune('j'))
	if m.Selected() != 0 {
		t.Fatalf("expected selected=0 on empty list, got %d", m.Selected())
	}
	m, _ = step(t, m, keyRune('k'))
	if m.Selected() != 0 {
		t.Fatalf("expected selected=0 on empty list after up, got %d", m.Selected())
	}

	// Add 3 entries.
	m, _ = step(t, m, EntryMsg{Entry: sampleEntry(1, http.MethodGet, "/one", 200, 10*time.Millisecond)})
	m, _ = step(t, m, EntryMsg{Entry: sampleEntry(2, http.MethodPost, "/two", 201, 20*time.Millisecond)})
	m, _ = step(t, m, EntryMsg{Entry: sampleEntry(3, http.MethodDelete, "/three", 204, 30*time.Millisecond)})

	if len(m.Entries()) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(m.Entries()))
	}

	// Move down with 'j' and arrow down.
	m, _ = step(t, m, keyRune('j'))
	if m.Selected() != 1 {
		t.Fatalf("expected selected=1 after 'j', got %d", m.Selected())
	}
	m, _ = step(t, m, keyCode(tea.KeyDown))
	if m.Selected() != 2 {
		t.Fatalf("expected selected=2 after down arrow, got %d", m.Selected())
	}

	// Clamp at upper bound (len-1).
	m, _ = step(t, m, keyRune('j'))
	m, _ = step(t, m, keyCode(tea.KeyDown))
	if m.Selected() != 2 {
		t.Fatalf("expected selected clamped at 2, got %d", m.Selected())
	}

	// Move up with 'k' and arrow up.
	m, _ = step(t, m, keyRune('k'))
	if m.Selected() != 1 {
		t.Fatalf("expected selected=1 after 'k', got %d", m.Selected())
	}
	m, _ = step(t, m, keyCode(tea.KeyUp))
	if m.Selected() != 0 {
		t.Fatalf("expected selected=0 after up arrow, got %d", m.Selected())
	}

	// Clamp at lower bound (0).
	m, _ = step(t, m, keyRune('k'))
	m, _ = step(t, m, keyCode(tea.KeyUp))
	if m.Selected() != 0 {
		t.Fatalf("expected selected clamped at 0, got %d", m.Selected())
	}
}

func TestEnterTogglesDetailWithHeadersAndBody(t *testing.T) {
	m := NewModel(SessionInfo{Status: StatusOnline}, nil, nil)
	entry := sampleEntry(7, http.MethodPost, "/orders?dry=1", 201, 15*time.Millisecond)
	m, _ = step(t, m, EntryMsg{Entry: entry})

	if m.ShowingDetail() {
		t.Fatal("expected detail view initially closed")
	}

	// Open detail view.
	m, _ = step(t, m, keyCode(tea.KeyEnter))
	if !m.ShowingDetail() {
		t.Fatal("expected detail view open after Enter")
	}

	view := m.View().Content
	for _, want := range []string{
		"X-Request-Id: req-123",
		"X-Trace-Id: trace-456",
		`{"hello":"world"}`,
		`{"ok":true}`,
		"/orders?dry=1",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("detail View() missing %q\nfull view:\n%s", want, view)
		}
	}

	// Toggle detail scroll and close.
	m, _ = step(t, m, keyCode(tea.KeyPgDown))
	m, _ = step(t, m, keyCode(tea.KeyPgUp))
	m, _ = step(t, m, keyCode(tea.KeyEnter))
	if m.ShowingDetail() {
		t.Fatal("expected detail view closed after second Enter")
	}
	if strings.Contains(m.View().Content, "X-Request-Id: req-123") {
		t.Fatal("expected request headers hidden when detail view is closed")
	}
}

func TestStatsAndStatusUpdatesReflectedInView(t *testing.T) {
	m := NewModel(SessionInfo{
		Status:         StatusOnline,
		PublicEndpoint: "app.localhost:8080",
		LocalAddr:      "127.0.0.1:8081",
		Reconnects:     0,
		ActiveSockets:  2,
	}, nil, nil)

	m, _ = step(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})

	// EntryMsg recomputes p50/p95 automatically.
	for i := 1; i <= 20; i++ {
		d := time.Duration(i) * time.Millisecond
		m, _ = step(t, m, EntryMsg{Entry: sampleEntry(uint64(i), http.MethodGet, "/items", 200, d)})
	}
	stats := m.Stats()
	if stats.P50 != 10*time.Millisecond {
		t.Fatalf("expected recomputed p50=10ms, got %v", stats.P50)
	}
	if stats.P95 != 19*time.Millisecond {
		t.Fatalf("expected recomputed p95=19ms, got %v", stats.P95)
	}

	// Explicit StatsMsg updates p50/p95/dropped in View.
	m, _ = step(t, m, StatsMsg{
		Stats: inspector.Stats{
			TotalCaptured: 42,
			DroppedEvents: 7,
			P50:           12 * time.Millisecond,
			P95:           88 * time.Millisecond,
		},
	})
	view := m.View().Content
	for _, want := range []string{StatusOnline, "12ms", "88ms", "Dropped: 7", "Captured: 42"} {
		if !strings.Contains(view, want) {
			t.Fatalf("View() missing %q after StatsMsg\nview:\n%s", want, view)
		}
	}

	// Transition through RECONNECTING and TAKEOVER.
	m, _ = step(t, m, StatusMsg{
		Info: SessionInfo{
			Status:         StatusReconnecting,
			PublicEndpoint: "app.localhost:8080",
			LocalAddr:      "127.0.0.1:8081",
			Reconnects:     1,
			ActiveSockets:  0,
		},
	})
	if v := m.View().Content; !strings.Contains(v, StatusReconnecting) || !strings.Contains(v, "Reconnects: 1") {
		t.Fatalf("View() did not reflect RECONNECTING status:\n%s", v)
	}

	m, _ = step(t, m, StatusMsg{
		Info: SessionInfo{
			Status:         StatusTakeover,
			PublicEndpoint: "app.localhost:8080",
			LocalAddr:      "127.0.0.1:8081",
			Reconnects:     2,
			ActiveSockets:  3,
		},
	})
	if v := m.View().Content; !strings.Contains(v, StatusTakeover) || !strings.Contains(v, "Sockets: 3") {
		t.Fatalf("View() did not reflect TAKEOVER status:\n%s", v)
	}
}

func TestTruncatedEntryMarkerAndReplayWarningAndCallback(t *testing.T) {
	var replayed []inspector.Entry
	onReplay := func(entry inspector.Entry) tea.Cmd {
		replayed = append(replayed, entry)
		return func() tea.Msg {
			replayedCopy := entry
			replayedCopy.ID = entry.ID + 100
			replayedCopy.Replayed = true
			return ReplayResultMsg{Entry: replayedCopy}
		}
	}

	m := NewModel(SessionInfo{Status: StatusOnline}, onReplay, nil)

	truncEntry := sampleEntry(10, http.MethodPost, "/upload", 200, 25*time.Millisecond)
	truncEntry.ReqTruncated = true
	truncEntry.RespTruncated = true
	truncEntry.BytesIn = 200 * 1024

	bypassEntry := sampleEntry(11, http.MethodGet, "/events", 200, 5*time.Millisecond)
	bypassEntry.Bypassed = true
	bypassEntry.Replayed = true

	m, _ = step(t, m, EntryMsg{Entry: truncEntry})
	m, _ = step(t, m, EntryMsg{Entry: bypassEntry})

	view := m.View().Content
	if !strings.Contains(view, "[TRUNC]") {
		t.Fatalf("expected [TRUNC] marker in View():\n%s", view)
	}
	if !strings.Contains(view, "[BYPASS]") || !strings.Contains(view, "[REPLAY]") {
		t.Fatalf("expected [BYPASS] and [REPLAY] markers in View():\n%s", view)
	}

	// Open detail view on truncated entry to check truncation notice.
	m, _ = step(t, m, keyCode(tea.KeyEnter))
	detailView := m.View().Content
	if !strings.Contains(detailView, "TRUNCATED at 64 KB") {
		t.Fatalf("expected truncation notice in detail view:\n%s", detailView)
	}

	// Press 'r' on truncated entry: sets warning AND invokes onReplay.
	m, cmd := step(t, m, keyRune('r'))
	if len(replayed) != 1 || replayed[0].ID != 10 {
		t.Fatalf("expected onReplay called once with entry 10, got %+v", replayed)
	}
	if m.Warning() == "" || !strings.Contains(m.Warning(), "64 KB") {
		t.Fatalf("expected truncation warning mentioning 64 KB, got %q", m.Warning())
	}
	if !strings.Contains(m.View().Content, m.Warning()) {
		t.Fatalf("expected warning banner in View():\n%s", m.View().Content)
	}
	if cmd == nil {
		t.Fatal("expected non-nil tea.Cmd from onReplay")
	}

	// Feed ReplayResultMsg back into model (success preserves truncation warning).
	m, _ = step(t, m, cmd())
	if !strings.Contains(m.Warning(), "64 KB") {
		t.Fatalf("expected truncation warning preserved after successful replay, got %q", m.Warning())
	}

	// Replay failure sets error warning.
	m, _ = step(t, m, ReplayResultMsg{Err: errors.New("connection refused")})
	if !strings.Contains(m.Warning(), "connection refused") {
		t.Fatalf("expected error in warning after ReplayResultMsg error, got %q", m.Warning())
	}
}

func TestClearEntriesAndCallback(t *testing.T) {
	clearCalls := 0
	m := NewModel(SessionInfo{Status: StatusOnline}, nil, func() {
		clearCalls++
	})

	m, _ = step(t, m, EntryMsg{Entry: sampleEntry(1, http.MethodGet, "/a", 200, 5*time.Millisecond)})
	m, _ = step(t, m, EntryMsg{Entry: sampleEntry(2, http.MethodGet, "/b", 200, 10*time.Millisecond)})
	m, _ = step(t, m, keyRune('j'))
	if m.Selected() != 1 {
		t.Fatalf("expected selected=1 before clear, got %d", m.Selected())
	}

	m, _ = step(t, m, keyRune('c'))
	if clearCalls != 1 {
		t.Fatalf("expected onClear called once, got %d", clearCalls)
	}
	if len(m.Entries()) != 0 {
		t.Fatalf("expected 0 entries after clear, got %d", len(m.Entries()))
	}
	if m.Selected() != 0 {
		t.Fatalf("expected selected=0 after clear, got %d", m.Selected())
	}
}

func TestRingCapAt500Entries(t *testing.T) {
	m := NewModel(SessionInfo{Status: StatusOnline}, nil, nil)
	for i := 1; i <= 520; i++ {
		m, _ = step(t, m, EntryMsg{Entry: sampleEntry(uint64(i), http.MethodGet, "/cap", 200, time.Millisecond)})
	}
	entries := m.Entries()
	if len(entries) != inspector.DefaultRingCapacity {
		t.Fatalf("expected entries capped at %d, got %d", inspector.DefaultRingCapacity, len(entries))
	}
	if entries[0].ID != 21 || entries[len(entries)-1].ID != 520 {
		t.Fatalf("unexpected ring bounds: first=%d last=%d", entries[0].ID, entries[len(entries)-1].ID)
	}
}

func TestQuitKeysReturnTeaQuit(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  tea.KeyPressMsg
	}{
		{name: "q", msg: keyRune('q')},
		{name: "ctrl+c", msg: tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewModel(SessionInfo{Status: StatusOnline}, nil, nil)
			m, cmd := step(t, m, tc.msg)
			if cmd == nil {
				t.Fatal("expected tea.Quit command, got nil")
			}
			if _, ok := cmd().(tea.QuitMsg); !ok {
				t.Fatalf("expected tea.QuitMsg from cmd(), got %T", cmd())
			}
			if m.View().Content != "" {
				t.Fatalf("expected empty View() when quitting, got %q", m.View().Content)
			}
		})
	}
}
