package tui

import (
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Jrgil20/rift/internal/inspector"
)

const (
	// StatusOnline indicates an active, healthy tunnel control session.
	StatusOnline = "ONLINE"
	// StatusReconnecting indicates the client lost connectivity and is backing off/reconnecting.
	StatusReconnecting = "RECONNECTING"
	// StatusTakeover indicates the session was re-established via atomic CN takeover.
	StatusTakeover = "TAKEOVER"

	defaultViewWidth   = 100
	defaultTableRows   = 15
	detailPreviewBytes = 1024
)

// SessionInfo describes the live tunnel session metadata rendered in the TUI header.
type SessionInfo struct {
	Status         string
	PublicEndpoint string
	LocalAddr      string
	Reconnects     int
	ActiveSockets  int
}

// EntryMsg delivers a newly captured HTTP transaction from the inspector to the TUI.
type EntryMsg struct {
	Entry inspector.Entry
}

// StatusMsg updates the session connection state and socket counters.
type StatusMsg struct {
	Info SessionInfo
}

// StatsMsg updates aggregate capture, drop, and percentile metrics.
type StatsMsg struct {
	Stats inspector.Stats
}

// ReplayResultMsg reports the outcome of an asynchronous request replay.
type ReplayResultMsg struct {
	Entry inspector.Entry
	Err   error
}

// ReplayFunc triggers an asynchronous replay of a captured entry and returns a tea.Cmd.
type ReplayFunc func(entry inspector.Entry) tea.Cmd

// Model implements the Bubble Tea state machine for live tunnel and L7 inspection.
type Model struct {
	SessionInfo
	entries      []inspector.Entry
	selected     int
	showDetail   bool
	detailScroll int
	stats        inspector.Stats
	warning      string
	width        int
	height       int
	quitting     bool
	onReplay     ReplayFunc
	onClear      func()
}

var (
	headerBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("63")).
			Padding(0, 1)

	statusOnlineStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("42"))

	statusReconnectStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("214"))

	statusTakeoverStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("51"))

	warningBannerStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("15")).
				Background(lipgloss.Color("196")).
				Padding(0, 1)

	tableHeaderStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("245"))

	selectedRowStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("229")).
				Background(lipgloss.Color("57"))

	normalRowStyle = lipgloss.NewStyle()

	detailBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.NormalBorder()).
			BorderForeground(lipgloss.Color("240")).
			Padding(0, 1)

	sectionTitleStyle = lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("39"))

	mutedStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("244"))

	footerStyle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("245"))
)

// NewModel creates an initialized Bubble Tea Model for the rift TUI.
func NewModel(info SessionInfo, onReplay ReplayFunc, onClear func()) Model {
	return Model{
		SessionInfo: info,
		width:       defaultViewWidth,
		onReplay:    onReplay,
		onClear:     onClear,
	}
}

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	return nil
}

// Update implements tea.Model, handling window resizes, telemetry updates, and keyboard shortcuts.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case EntryMsg:
		m.entries = append(m.entries, cloneEntry(msg.Entry))
		if len(m.entries) > inspector.DefaultRingCapacity {
			excess := len(m.entries) - inspector.DefaultRingCapacity
			remaining := make([]inspector.Entry, inspector.DefaultRingCapacity)
			copy(remaining, m.entries[excess:])
			m.entries = remaining
			if m.selected >= excess {
				m.selected -= excess
			} else {
				m.selected = 0
			}
		}
		if m.selected >= len(m.entries) && len(m.entries) > 0 {
			m.selected = len(m.entries) - 1
		}
		m.stats.TotalCaptured++
		m.recomputePercentiles()
		return m, nil

	case StatusMsg:
		m.SessionInfo = msg.Info
		return m, nil

	case StatsMsg:
		m.stats = msg.Stats
		return m, nil

	case ReplayResultMsg:
		if msg.Err != nil {
			m.warning = fmt.Sprintf("Replay failed: %v", msg.Err)
		} else if strings.HasPrefix(m.warning, "Replay failed:") {
			m.warning = ""
		}
		return m, nil

	case tea.KeyPressMsg:
		switch msg.String() {
		case "j", "down":
			if len(m.entries) > 0 && m.selected < len(m.entries)-1 {
				m.selected++
				m.detailScroll = 0
			}
			return m, nil

		case "k", "up":
			if m.selected > 0 {
				m.selected--
				m.detailScroll = 0
			}
			return m, nil

		case "pgdown", "]":
			if m.showDetail {
				m.detailScroll++
			}
			return m, nil

		case "pgup", "[":
			if m.showDetail && m.detailScroll > 0 {
				m.detailScroll--
			}
			return m, nil

		case "enter":
			m.showDetail = !m.showDetail
			m.detailScroll = 0
			return m, nil

		case "r":
			if len(m.entries) > 0 && m.selected >= 0 && m.selected < len(m.entries) {
				sel := cloneEntry(m.entries[m.selected])
				if sel.ReqTruncated {
					m.warning = "WARNING: request body was truncated at 64 KB"
				} else {
					m.warning = ""
				}
				if m.onReplay != nil {
					return m, m.onReplay(sel)
				}
			}
			return m, nil

		case "c":
			m.entries = nil
			m.selected = 0
			m.detailScroll = 0
			m.warning = ""
			m.stats.P50 = 0
			m.stats.P95 = 0
			if m.onClear != nil {
				m.onClear()
			}
			return m, nil

		case "q", "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		}
	}

	return m, nil
}

// View implements tea.Model, rendering the header, traffic table, optional detail pane, and footer.
func (m Model) View() tea.View {
	if m.quitting {
		v := tea.NewView("")
		v.AltScreen = true
		return v
	}

	var sections []string
	sections = append(sections, m.renderHeader())

	if m.warning != "" {
		sections = append(sections, warningBannerStyle.Render(m.warning))
	}

	sections = append(sections, m.renderTable())

	if m.showDetail && len(m.entries) > 0 && m.selected >= 0 && m.selected < len(m.entries) {
		sections = append(sections, m.renderDetail(m.entries[m.selected]))
	}

	sections = append(sections, footerStyle.Render("Keys: j/k ↑/↓ nav • enter detail • r replay • c clear • q/ctrl+c quit"))

	v := tea.NewView(strings.Join(sections, "\n"))
	v.AltScreen = true
	return v
}

// Selected returns the currently highlighted entry index.
func (m Model) Selected() int {
	return m.selected
}

// Entries returns a copy of the entries currently held by the TUI model.
func (m Model) Entries() []inspector.Entry {
	if len(m.entries) == 0 {
		return nil
	}
	out := make([]inspector.Entry, len(m.entries))
	for i, e := range m.entries {
		out[i] = cloneEntry(e)
	}
	return out
}

// ShowingDetail reports whether the detail panel is currently expanded.
func (m Model) ShowingDetail() bool {
	return m.showDetail
}

// Warning returns the active warning banner text, if any.
func (m Model) Warning() string {
	return m.warning
}

// Stats returns the current latency and counter snapshot displayed by the TUI.
func (m Model) Stats() inspector.Stats {
	return m.stats
}

func (m *Model) recomputePercentiles() {
	if len(m.entries) == 0 {
		m.stats.P50 = 0
		m.stats.P95 = 0
		return
	}
	durations := make([]time.Duration, len(m.entries))
	for i, e := range m.entries {
		durations[i] = e.Duration
	}
	slices.Sort(durations)
	m.stats.P50 = percentile(durations, 0.50)
	m.stats.P95 = percentile(durations, 0.95)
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

func (m Model) renderHeader() string {
	status := m.Status
	if status == "" {
		status = "UNKNOWN"
	}

	var statusBadge string
	switch status {
	case StatusOnline:
		statusBadge = statusOnlineStyle.Render(status)
	case StatusReconnecting:
		statusBadge = statusReconnectStyle.Render(status)
	case StatusTakeover:
		statusBadge = statusTakeoverStyle.Render(status)
	default:
		statusBadge = lipgloss.NewStyle().Bold(true).Render(status)
	}

	pub := sanitizeText(m.PublicEndpoint)
	if pub == "" {
		pub = "-"
	}
	loc := sanitizeText(m.LocalAddr)
	if loc == "" {
		loc = "-"
	}

	line1 := fmt.Sprintf("rift  %s  %s -> %s", statusBadge, pub, loc)
	line2 := fmt.Sprintf(
		"Reconnects: %d | Sockets: %d | Captured: %d | p50: %s | p95: %s | Dropped: %d",
		m.Reconnects,
		m.ActiveSockets,
		m.stats.TotalCaptured,
		formatDuration(m.stats.P50),
		formatDuration(m.stats.P95),
		m.stats.DroppedEvents,
	)

	content := line1 + "\n" + line2
	if m.width > 4 {
		return headerBoxStyle.Width(m.width - 2).Render(content)
	}
	return headerBoxStyle.Render(content)
}

func (m Model) renderTable() string {
	var b strings.Builder
	b.WriteString(tableHeaderStyle.Render(fmt.Sprintf("  %-5s %-6s %-7s %-32s %-10s %-10s %s", "ID", "STATUS", "METHOD", "PATH", "DURATION", "SIZE", "FLAGS")))
	b.WriteByte('\n')

	if len(m.entries) == 0 {
		b.WriteString(mutedStyle.Render("  Waiting for captured HTTP requests..."))
		return b.String()
	}

	maxRows := defaultTableRows
	if m.height > 0 {
		reserved := 8
		if m.showDetail {
			reserved += 12
		}
		if m.warning != "" {
			reserved += 2
		}
		avail := m.height - reserved
		if avail < 3 {
			avail = 3
		}
		maxRows = avail
	}

	start, end := visibleWindow(len(m.entries), m.selected, maxRows)
	for i := start; i < end; i++ {
		e := m.entries[i]
		cursor := "  "
		if i == m.selected {
			cursor = "> "
		}

		path := sanitizeText(e.Path)
		if path == "" {
			path = "/"
		}
		if len(path) > 32 {
			path = path[:29] + "..."
		}

		size := e.BytesIn + e.BytesOut
		if size == 0 {
			size = int64(len(e.ReqBody) + len(e.RespBody))
		}

		flags := formatEntryFlags(e)
		row := fmt.Sprintf(
			"%s%-5d %-6d %-7s %-32s %-10s %-10s %s",
			cursor,
			e.ID,
			e.StatusCode,
			sanitizeText(e.Method),
			path,
			formatDuration(e.Duration),
			formatBytes(size),
			flags,
		)

		if i == m.selected {
			b.WriteString(selectedRowStyle.Render(row))
		} else {
			b.WriteString(normalRowStyle.Render(row))
		}
		if i < end-1 {
			b.WriteByte('\n')
		}
	}

	return b.String()
}

func (m Model) renderDetail(e inspector.Entry) string {
	var lines []string
	path := sanitizeText(e.Path)
	if path == "" {
		path = "/"
	}
	target := path
	if e.Host != "" {
		target = sanitizeText(e.Host) + path
	}

	lines = append(lines, sectionTitleStyle.Render(fmt.Sprintf(
		"Detail #%d: %s %s -> %d (%s)",
		e.ID, sanitizeText(e.Method), target, e.StatusCode, formatDuration(e.Duration),
	)))

	if e.Bypassed {
		lines = append(lines, mutedStyle.Render("[BYPASS] Streaming traffic (WebSocket/SSE): body capture skipped"))
	}
	if e.Replayed {
		lines = append(lines, mutedStyle.Render("[REPLAY] Executed via local replay"))
	}

	lines = append(lines, sectionTitleStyle.Render("Request Headers:"))
	lines = append(lines, formatHeaders(e.ReqHeaders)...)

	reqNotice := ""
	if e.ReqTruncated {
		reqNotice = " [TRUNCATED at 64 KB]"
	}
	lines = append(lines, sectionTitleStyle.Render("Request Body"+reqNotice+":"))
	lines = append(lines, formatBodyPreview(e.ReqBody, e.ReqTruncated, e.Bypassed)...)

	lines = append(lines, sectionTitleStyle.Render("Response Headers:"))
	lines = append(lines, formatHeaders(e.RespHeaders)...)

	respNotice := ""
	if e.RespTruncated {
		respNotice = " [TRUNCATED at 64 KB]"
	}
	lines = append(lines, sectionTitleStyle.Render("Response Body"+respNotice+":"))
	lines = append(lines, formatBodyPreview(e.RespBody, e.RespTruncated, e.Bypassed)...)

	scroll := m.detailScroll
	if scroll >= len(lines) {
		scroll = len(lines) - 1
	}
	if scroll < 0 {
		scroll = 0
	}
	visible := lines[scroll:]

	content := strings.Join(visible, "\n")
	if m.width > 4 {
		return detailBoxStyle.Width(m.width - 2).Render(content)
	}
	return detailBoxStyle.Render(content)
}

func formatEntryFlags(e inspector.Entry) string {
	var flags []string
	if e.Replayed {
		flags = append(flags, "[REPLAY]")
	}
	if e.ReqTruncated || e.RespTruncated {
		flags = append(flags, "[TRUNC]")
	}
	if e.Bypassed {
		flags = append(flags, "[BYPASS]")
	}
	return strings.Join(flags, " ")
}

func formatHeaders(h http.Header) []string {
	if len(h) == 0 {
		return []string{"  (none)"}
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, fmt.Sprintf("  %s: %s", sanitizeText(k), sanitizeText(strings.Join(h[k], ", "))))
	}
	return lines
}

func formatBodyPreview(body []byte, truncated, bypassed bool) []string {
	if bypassed {
		return []string{"  (bypassed for streaming traffic)"}
	}
	if len(body) == 0 {
		if truncated {
			return []string{"  (truncated at 64 KB)"}
		}
		return []string{"  (empty)"}
	}

	preview := body
	clipped := false
	if len(preview) > detailPreviewBytes {
		preview = preview[:detailPreviewBytes]
		clipped = true
	}

	if !utf8.Valid(preview) {
		return []string{fmt.Sprintf("  (binary payload, %d bytes captured)", len(body))}
	}

	sanitized := sanitizeText(string(preview))
	rawLines := strings.Split(sanitized, "\n")
	out := make([]string, 0, len(rawLines)+1)
	for _, l := range rawLines {
		out = append(out, "  "+l)
	}
	if clipped {
		out = append(out, fmt.Sprintf("  ... (%d bytes total captured)", len(body)))
	}
	if truncated {
		out = append(out, "  [truncated at 64 KB]")
	}
	return out
}

func sanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		} else if r != '\r' {
			b.WriteRune('.')
		}
	}
	return b.String()
}

func visibleWindow(total, selected, maxRows int) (int, int) {
	if total <= maxRows || maxRows <= 0 {
		return 0, total
	}
	start := selected - maxRows/2
	if start < 0 {
		start = 0
	}
	end := start + maxRows
	if end > total {
		end = total
		start = end - maxRows
		if start < 0 {
			start = 0
		}
	}
	return start, end
}

func formatDuration(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Millisecond {
		return d.Round(time.Microsecond).String()
	}
	if d < time.Second {
		return d.Round(100 * time.Microsecond).String()
	}
	return d.Round(time.Millisecond).String()
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	}
}

func cloneEntry(e inspector.Entry) inspector.Entry {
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
