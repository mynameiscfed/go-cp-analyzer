package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	// Adaptive color palette (readable on both dark and light terminals, without solid background fills).
	colorAccent  = lipgloss.AdaptiveColor{Light: "#0077B6", Dark: "#00B4D8"}
	colorText    = lipgloss.AdaptiveColor{Light: "#1F2937", Dark: "#E5E7EB"}
	colorMuted   = lipgloss.AdaptiveColor{Light: "#6B7280", Dark: "#9CA3AF"}
	colorBorder  = lipgloss.AdaptiveColor{Light: "#D1D5DB", Dark: "#374151"}
	colorWarn    = lipgloss.AdaptiveColor{Light: "#B45309", Dark: "#F59E0B"}
	colorDanger  = lipgloss.AdaptiveColor{Light: "#B91C1C", Dark: "#F87171"}
	colorOK      = lipgloss.AdaptiveColor{Light: "#047857", Dark: "#34D399"}
	colorSelBg   = lipgloss.AdaptiveColor{Light: "#DBEAFE", Dark: "#1E3A5F"}
	colorSelText = lipgloss.AdaptiveColor{Light: "#111827", Dark: "#FFFFFF"}

	headerBarStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorAccent).
			BorderStyle(lipgloss.NormalBorder()).
			BorderBottom(true).
			BorderForeground(colorBorder)

	tabStyle = lipgloss.NewStyle().
			Padding(0, 1).
			Foreground(colorMuted)

	activeTabStyle = lipgloss.NewStyle().
			Padding(0, 1).
			Foreground(colorSelText).
			Background(colorAccent).
			Bold(true)

	panelStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(colorBorder).
			Padding(0, 1)

	sectionStyle = lipgloss.NewStyle().
			Foreground(colorAccent).
			Bold(true)

	labelStyle = lipgloss.NewStyle().
			Foreground(colorMuted)

	valueStyle = lipgloss.NewStyle().
			Foreground(colorText).
			Bold(true)

	okStyle = lipgloss.NewStyle().
		Foreground(colorOK).
		Bold(true)

	warnStyle = lipgloss.NewStyle().
			Foreground(colorWarn).
			Bold(true)

	dangerStyle = lipgloss.NewStyle().
			Foreground(colorDanger).
			Bold(true)

	selectedRowStyle = lipgloss.NewStyle().
				Background(colorSelBg).
				Foreground(colorSelText).
				Bold(true)

	selectedFilterStyle = lipgloss.NewStyle().
				Foreground(colorSelText).
				Background(colorAccent).
				Bold(true).
				Padding(0, 1)

	filterChipStyle = lipgloss.NewStyle().
			Foreground(colorText).
			Padding(0, 1)

	footerStyle = lipgloss.NewStyle().
			Foreground(colorMuted).
			BorderStyle(lipgloss.NormalBorder()).
			BorderTop(true).
			BorderForeground(colorBorder)
)

type filterField int

const (
	srcIP filterField = iota
	dstIP
	srcPort
	dstPort
	proto
)

type model struct {
	width        int
	height       int
	activeTab    int
	tabs         []string
	talkerMetric talkerMetric
	showHelp     bool
	statusMsg    string

	// Flow Explorer state
	activeFilter         filterField
	srcIPFilter          string
	dstIPFilter          string
	srcPortFilter        string
	dstPortFilter        string
	protoFilter          string
	filterResetOnly      bool
	filterUnansweredOnly bool
	filterAsymmetricOnly bool
	filterIPv6Only       bool
	sortField            flowSortField
	sortDesc             bool
	filteredConns        []connection
	editing              bool
	showDetail           bool
	selectedFlow         int
	scrollPos            int
}

func initialModel() model {
	m := model{
		width:  100,
		height: 30,
		tabs: []string{
			"1:Overview",
			"2:Protocols",
			"3:Top Talkers",
			"4:Flow Explorer",
			"5:Conn Rates",
		},
		activeTab: 0,
		sortField: sortByBytes,
		sortDesc:  true,
	}
	m.applyFilters()
	return m
}

func (m model) Init() tea.Cmd {
	return nil
}

func (m model) flowPageSize() int {
	// Reserve header (3) + tab bar (2) + filter bar (3) + table header (2) + footer (2) + padding (3)
	reserved := 15
	if m.editing {
		reserved += 5
	}
	if m.showDetail {
		reserved += 11
	}
	avail := m.height - reserved
	if avail < 5 {
		avail = 5
	}
	return avail
}

func (m *model) clampSelection() {
	if len(m.filteredConns) == 0 {
		m.selectedFlow = 0
		m.scrollPos = 0
		m.showDetail = false
		return
	}
	if m.selectedFlow < 0 {
		m.selectedFlow = 0
	}
	if m.selectedFlow >= len(m.filteredConns) {
		m.selectedFlow = len(m.filteredConns) - 1
	}
	pageSize := m.flowPageSize()
	if m.selectedFlow < m.scrollPos {
		m.scrollPos = m.selectedFlow
	}
	if m.selectedFlow >= m.scrollPos+pageSize {
		m.scrollPos = m.selectedFlow - pageSize + 1
	}
	maxScroll := len(m.filteredConns) - pageSize
	if maxScroll < 0 {
		maxScroll = 0
	}
	if m.scrollPos > maxScroll {
		m.scrollPos = maxScroll
	}
	if m.scrollPos < 0 {
		m.scrollPos = 0
	}
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		m.clampSelection()
		return m, nil

	case tea.KeyMsg:
		key := msg.String()
		if key == "ctrl+c" {
			return m, tea.Quit
		}

		if m.showHelp {
			if key == "?" || key == "esc" || key == "q" || key == "enter" {
				m.showHelp = false
			}
			return m, nil
		}

		if m.editing {
			return m.updateFilterEdit(msg)
		}

		// Global hotkeys when not editing filters
		switch key {
		case "q":
			return m, tea.Quit
		case "?":
			m.showHelp = true
			return m, nil
		case "1", "2", "3", "4", "5":
			idx := int(key[0] - '1')
			if idx >= 0 && idx < len(m.tabs) {
				m.activeTab = idx
				m.showDetail = false
			}
			return m, nil
		case "left", "h", "shift+tab":
			if m.activeTab > 0 {
				m.activeTab--
				m.showDetail = false
			}
			return m, nil
		case "right", "l", "tab":
			if m.activeTab < len(m.tabs)-1 {
				m.activeTab++
				m.showDetail = false
			}
			return m, nil
		case "m":
			if m.activeTab == 1 || m.activeTab == 2 {
				m.talkerMetric = (m.talkerMetric + 1) % 3
			}
			return m, nil
		case "e":
			out := defaultExportName("report", ".html")
			if err := generateHTMLReport(out); err != nil {
				m.statusMsg = fmt.Sprintf("HTML export failed: %v", err)
			} else {
				m.statusMsg = fmt.Sprintf("Exported HTML report to %s", out)
			}
			return m, nil
		case "x":
			out := defaultExportName("flows", ".csv")
			if err := exportFlowsCSV(out, m.filteredConns); err != nil {
				m.statusMsg = fmt.Sprintf("CSV export failed: %v", err)
			} else {
				m.statusMsg = fmt.Sprintf("Exported %d flows to %s", len(m.filteredConns), out)
			}
			return m, nil
		}

		// Flow Explorer specific controls
		if m.activeTab == 3 {
			switch key {
			case "/":
				m.editing = true
				m.showDetail = false
			case "enter":
				if len(m.filteredConns) > 0 {
					m.showDetail = !m.showDetail
					m.clampSelection()
				}
			case "esc":
				if m.showDetail {
					m.showDetail = false
				}
			case "up", "k":
				if m.selectedFlow > 0 {
					m.selectedFlow--
					m.clampSelection()
				}
			case "down", "j":
				if m.selectedFlow < len(m.filteredConns)-1 {
					m.selectedFlow++
					m.clampSelection()
				}
			case "pgup":
				m.selectedFlow -= m.flowPageSize()
				m.clampSelection()
			case "pgdown":
				m.selectedFlow += m.flowPageSize()
				m.clampSelection()
			case "g", "home":
				m.selectedFlow = 0
				m.clampSelection()
			case "G", "end":
				if len(m.filteredConns) > 0 {
					m.selectedFlow = len(m.filteredConns) - 1
				}
				m.clampSelection()
			case "s":
				m.sortField = (m.sortField + 1) % 7
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "S":
				m.sortDesc = !m.sortDesc
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "r":
				m.filterResetOnly = !m.filterResetOnly
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "u":
				m.filterUnansweredOnly = !m.filterUnansweredOnly
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "a":
				m.filterAsymmetricOnly = !m.filterAsymmetricOnly
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "6":
				m.filterIPv6Only = !m.filterIPv6Only
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			case "c":
				m.clearAllFilters()
			case "w":
				if len(m.filteredConns) > 0 && m.selectedFlow < len(m.filteredConns) {
					m.statusMsg = "Wireshark: " + m.filteredConns[m.selectedFlow].wiresharkFilter()
				}
			}
		}
	}
	return m, nil
}

func (m model) updateFilterEdit(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter", "esc":
		m.editing = false
		m.applyFilters()
		m.selectedFlow = 0
		m.scrollPos = 0
		m.clampSelection()
	case "up", "shift+tab":
		if m.activeFilter > srcIP {
			m.activeFilter--
		} else {
			m.activeFilter = proto
		}
	case "down", "tab":
		if m.activeFilter < proto {
			m.activeFilter++
		} else {
			m.activeFilter = srcIP
		}
	case "backspace":
		changed := false
		switch m.activeFilter {
		case srcIP:
			if m.srcIPFilter != "" {
				m.srcIPFilter = trimLastRune(m.srcIPFilter)
				changed = true
			}
		case dstIP:
			if m.dstIPFilter != "" {
				m.dstIPFilter = trimLastRune(m.dstIPFilter)
				changed = true
			}
		case srcPort:
			if m.srcPortFilter != "" {
				m.srcPortFilter = trimLastRune(m.srcPortFilter)
				changed = true
			}
		case dstPort:
			if m.dstPortFilter != "" {
				m.dstPortFilter = trimLastRune(m.dstPortFilter)
				changed = true
			}
		case proto:
			if m.protoFilter != "" {
				m.protoFilter = trimLastRune(m.protoFilter)
				changed = true
			}
		}
		if changed {
			m.applyFilters()
			m.selectedFlow = 0
			m.scrollPos = 0
		}
	default:
		if msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
			var added string
			switch m.activeFilter {
			case srcIP:
				added = filterRunes(msg.Runes, isIPFilterRune)
				m.srcIPFilter += added
			case dstIP:
				added = filterRunes(msg.Runes, isIPFilterRune)
				m.dstIPFilter += added
			case srcPort:
				added = filterRunes(msg.Runes, isASCIIDigit)
				m.srcPortFilter += added
			case dstPort:
				added = filterRunes(msg.Runes, isASCIIDigit)
				m.dstPortFilter += added
			case proto:
				added = filterRunes(msg.Runes, isASCIIAlphaNum)
				m.protoFilter += added
			}
			if added != "" {
				m.applyFilters()
				m.selectedFlow = 0
				m.scrollPos = 0
			}
		}
	}
	return m, nil
}

func (m *model) clearAllFilters() {
	m.srcIPFilter = ""
	m.dstIPFilter = ""
	m.srcPortFilter = ""
	m.dstPortFilter = ""
	m.protoFilter = ""
	m.filterResetOnly = false
	m.filterUnansweredOnly = false
	m.filterAsymmetricOnly = false
	m.filterIPv6Only = false
	m.applyFilters()
	m.selectedFlow = 0
	m.scrollPos = 0
}

func defaultExportName(prefix, ext string) string {
	if captureFile == "" {
		return prefix + ext
	}
	base := strings.TrimSuffix(filepath.Base(captureFile), filepath.Ext(captureFile))
	if base == "" {
		return prefix + ext
	}
	return base + "-" + prefix + ext
}

func trimLastRune(s string) string {
	runes := []rune(s)
	if len(runes) == 0 {
		return ""
	}
	return string(runes[:len(runes)-1])
}

func filterRunes(runes []rune, allow func(rune) bool) string {
	var b strings.Builder
	for _, r := range runes {
		if allow(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isASCIIAlphaNum(r rune) bool {
	return isASCIIDigit(r) || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// isIPFilterRune allows IPv4/IPv6 characters plus '/' for CIDR prefixes (e.g. 192.168.1.0/24).
func isIPFilterRune(r rune) bool {
	return isASCIIDigit(r) || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '.' || r == ':' || r == '/' || r == '[' || r == ']'
}

func (m *model) applyFilters() {
	filtered := make([]connection, 0, len(connectionTable))
	for _, conn := range connectionTable {
		if conn != nil && m.matchesFilters(*conn) {
			filtered = append(filtered, *conn)
		}
	}
	sortConnections(filtered, m.sortField, m.sortDesc)
	m.filteredConns = filtered
}

func (m *model) matchesFilters(conn connection) bool {
	if m.filterResetOnly && !conn.isReset() {
		return false
	}
	if m.filterUnansweredOnly && !conn.isUnansweredSYN() {
		return false
	}
	if m.filterAsymmetricOnly && !conn.isAsymmetric() {
		return false
	}
	if m.filterIPv6Only && !conn.isIPv6() {
		return false
	}
	if !ipMatchesFilter(conn.srcAddr, m.srcIPFilter) {
		return false
	}
	if !ipMatchesFilter(conn.dstAddr, m.dstIPFilter) {
		return false
	}
	if m.srcPortFilter != "" {
		port, err := strconv.Atoi(m.srcPortFilter)
		if err != nil || int(conn.srcPort) != port {
			return false
		}
	}
	if m.dstPortFilter != "" {
		port, err := strconv.Atoi(m.dstPortFilter)
		if err != nil || int(conn.dstPort) != port {
			return false
		}
	}
	if m.protoFilter != "" {
		f := strings.ToLower(m.protoFilter)
		protoStr := strings.ToLower(protocolName(conn.protocol))
		protoNum := strconv.Itoa(int(conn.protocol))
		if !strings.Contains(protoStr, f) && protoNum != f {
			return false
		}
	}
	return true
}

func (m model) View() string {
	w := m.contentWidth()
	var sections []string

	sections = append(sections, m.renderHeader(w))
	sections = append(sections, m.renderTabBar(w))

	if m.showHelp {
		sections = append(sections, m.renderHelpOverlay(w))
	} else {
		switch m.activeTab {
		case 0:
			sections = append(sections, m.renderOverview(w))
		case 1:
			sections = append(sections, m.renderProtocols(w))
		case 2:
			sections = append(sections, m.renderTopTalkers(w))
		case 3:
			sections = append(sections, m.renderFlowExplorer(w))
		case 4:
			sections = append(sections, m.renderConnRates(w))
		}
	}

	sections = append(sections, m.renderFooter(w))
	return strings.Join(sections, "\n")
}

func (m model) contentWidth() int {
	if m.width <= 0 {
		return 100
	}
	if m.width < 60 {
		return 60
	}
	return m.width
}

func (m model) renderHeader(w int) string {
	fileLabel := captureFile
	if fileLabel == "" {
		fileLabel = "capture"
	} else {
		fileLabel = filepath.Base(fileLabel)
	}

	window := "n/a"
	if hasPacketTime {
		window = fmt.Sprintf("%s → %s UTC",
			firstPacketTime.UTC().Format("15:04:05"),
			lastPacketTime.UTC().Format("15:04:05"))
	}

	meta := fmt.Sprintf("File: %s  |  %s (%s)  |  %s pkts  |  %s",
		fileLabel,
		window,
		formatDurationShort(captureDuration()),
		formatCount(totalPackets),
		formatBytes(totalBytes),
	)
	line := "go-cp-analyzer  •  " + meta
	return headerBarStyle.Width(w).Render(truncateStr(line, w))
}

func (m model) renderTabBar(w int) string {
	var parts []string
	for i, tab := range m.tabs {
		if i == m.activeTab {
			parts = append(parts, activeTabStyle.Render(tab))
		} else {
			parts = append(parts, tabStyle.Render(tab))
		}
	}
	return lipgloss.NewStyle().MaxWidth(w).Render(strings.Join(parts, " "))
}

func (m model) renderFooter(w int) string {
	var keys string
	switch {
	case m.showHelp:
		keys = "Esc/?/q: Close Help"
	case m.editing:
		keys = "Type: Live Filter (CIDR ok)  •  ↑/↓/Tab: Field  •  Backspace: Del  •  Enter/Esc: Done"
	case m.activeTab == 3:
		keys = "↑↓/jk: Row  •  Enter: Details  •  /: Filter  •  r/u/a/6: Anomalies  •  c: Clear  •  s/S: Sort  •  w: Wireshark  •  x: CSV  •  ?: Help"
	case m.activeTab == 1 || m.activeTab == 2:
		keys = "1-5/←→: Tabs  •  m: Cycle Metric (" + m.talkerMetric.String() + ")  •  e: Export HTML  •  ?: Help  •  q: Quit"
	default:
		keys = "1-5/←→: Tabs  •  e: Export HTML  •  x: Export CSV  •  ?: Help  •  q: Quit"
	}

	content := truncateStr(keys, w)
	if m.statusMsg != "" {
		content = okStyle.Render(truncateStr(m.statusMsg, w)) + "\n" + content
	}
	return footerStyle.Width(w).Render(content)
}

func (m model) renderHelpOverlay(w int) string {
	lines := []string{
		sectionStyle.Render("Keyboard Shortcuts"),
		"",
		"Global:",
		"  1 - 5             Jump directly to tab",
		"  ← / →, h / l      Previous / next tab (also Tab / Shift+Tab)",
		"  e                 Export standalone HTML report",
		"  x                 Export currently filtered flows to CSV",
		"  ?                 Toggle this help screen",
		"  q / Ctrl+C        Quit",
		"",
		"Protocols & Top Talkers:",
		"  m                 Cycle ranking metric: Bytes → Packets → Flows",
		"",
		"Flow Explorer:",
		"  ↑/↓, j/k, PgUp/Dn Navigate flows (g/G for top/bottom)",
		"  Enter             Open / close Flow Detail Drawer + Wireshark filter",
		"  /                 Edit live filters (CIDR like 192.168.1.0/24 or fe80::/10 supported)",
		"  r / u / a / 6     Toggle RSTs / Unanswered SYNs / Asymmetric / IPv6",
		"  c                 Clear all filters & anomaly toggles",
		"  s / S             Cycle sort column / flip sort direction",
		"  w                 Show Wireshark display filter for selected flow in footer",
	}
	return panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(lines, "\n"))
}

// renderOverview implements Tab 1: Incident Triage Dashboard.
func (m model) renderOverview(w int) string {
	var blocks []string

	var avgPacketSize int64
	if totalPackets > 0 {
		avgPacketSize = totalBytes / int64(totalPackets)
	}
	dur := captureDuration()
	avgPPS, avgMbps := 0.0, 0.0
	if dur > 0 {
		secs := dur.Seconds()
		avgPPS = float64(totalPackets) / secs
		avgMbps = float64(totalBytes) * 8 / 1_000_000 / secs
	}
	peakPPS, peakPPSSec := peakPerSecondInt(ppsStats)
	peakMbps, peakMbpsSec := peakThroughputMbps(bpsStats)

	// 1. Traffic Summary
	summaryLines := []string{
		sectionStyle.Render("Traffic Summary"),
		fmt.Sprintf("%s %s   %s %s   %s %s",
			labelStyle.Render("Total Packets:"), valueStyle.Render(fmt.Sprintf("%d", totalPackets)),
			labelStyle.Render("Total Bytes:"), valueStyle.Render(formatBytes(totalBytes)),
			labelStyle.Render("Avg Size:"), valueStyle.Render(fmt.Sprintf("%d B", avgPacketSize)),
		),
		fmt.Sprintf("%s %s   %s %s",
			labelStyle.Render("Packets/sec:"), valueStyle.Render(fmt.Sprintf("%.2f avg / %d peak (%s)", avgPPS, peakPPS, formatSecUTC(peakPPSSec))),
			labelStyle.Render("Throughput:"), valueStyle.Render(fmt.Sprintf("%.2f avg / %.2f peak Mbps (%s)", avgMbps, peakMbps, formatSecUTC(peakMbpsSec))),
		),
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(summaryLines, "\n")))

	// 2. Health & Anomalies
	anom := computeAnomalies()
	healthLines := []string{
		sectionStyle.Render("Health & Anomalies"),
		fmt.Sprintf("  %s   %s   %s   %s",
			renderStatusCount("TCP RST Flows", anom.ResetFlows, true),
			renderStatusCount("Unanswered SYNs", anom.UnansweredSYNs, true),
			renderStatusCount("Asymmetric/One-way", anom.AsymmetricFlows, false),
			renderStatusCount("Mid-stream TCP pkts", anom.MidStreamTCPPackets, false),
		),
		fmt.Sprintf("  %s   %s   %s",
			renderStatusCount("Truncated pkts (snaplen)", anom.TruncatedPackets, true),
			renderStatusCount("Non-Ethernet", anom.NonEthernetPackets, false),
			renderStatusCount("ICMP Errors", anom.ICMPErrors, true),
		),
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(healthLines, "\n")))

	// 3. Activity Sparklines
	sparkWidth := clampInt(w-28, 16, 64)
	sparkLines := []string{
		sectionStyle.Render("Activity Timeline (per-second)"),
		fmt.Sprintf("  %-14s %s  (peak %d pps)", "Packets/sec:", renderSparkline(ppsStats, sparkWidth), peakPPS),
		fmt.Sprintf("  %-14s %s  (peak %.2f Mbps)", "Throughput:", renderSparklineInt64(bpsStats, sparkWidth), peakMbps),
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(sparkLines, "\n")))

	// 4. Packet Size Distribution
	blocks = append(blocks, m.renderPacketDistributionBox(w))

	return strings.Join(blocks, "\n")
}

func (m model) renderPacketDistributionBox(w int) string {
	lines := []string{sectionStyle.Render("Packet Size Distribution")}

	var keys []int
	for k := range packetLengthStats {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	maxCount := 0
	for _, count := range packetLengthStats {
		if count > maxCount {
			maxCount = count
		}
	}
	if maxCount == 0 {
		maxCount = 1
	}

	barWidth := clampInt(w-36, 12, 45)
	if len(keys) == 0 {
		lines = append(lines, labelStyle.Render("  No packet size data available"))
	} else {
		for _, k := range keys {
			count := packetLengthStats[k]
			pct := 0.0
			if totalPackets > 0 {
				pct = float64(count) / float64(totalPackets) * 100
			}
			barLen := (count * barWidth) / maxCount
			bar := strings.Repeat("█", barLen)
			lines = append(lines, fmt.Sprintf("  %-7s: %6d (%5.1f%%) %s", formatPacketSizeBucket(k), count, pct, bar))
		}
	}
	return panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(lines, "\n"))
}

// renderProtocols implements Tab 2: L2-L4 Protocols, TCP Flags, VLANs/ARP/ICMP & Top Services.
func (m model) renderProtocols(w int) string {
	var blocks []string

	// L2/L3/L4 Summary
	lLines := []string{
		sectionStyle.Render("Protocol Breakdown"),
		fmt.Sprintf("  Ethernet: %-8s  TCP: %-8s  UDP: %-8s  Non-Ethernet: %s",
			formatPct(ethernetStats["count"], totalPackets),
			formatPct(tcpStats["count"], totalPackets),
			formatPct(udpStats["count"], totalPackets),
			formatPct(ethernetStats["countErr"], totalPackets),
		),
	}

	var ethKeys []string
	for p := range etherType {
		ethKeys = append(ethKeys, p)
	}
	sort.Strings(ethKeys)
	if len(ethKeys) > 0 {
		var parts []string
		for _, p := range ethKeys {
			parts = append(parts, fmt.Sprintf("%s=%d", p, etherType[p]))
		}
		lLines = append(lLines, "  EtherTypes: "+strings.Join(parts, "  "))
	}

	// VLANs
	if len(vlanStats) > 0 {
		var vids []int
		for v := range vlanStats {
			vids = append(vids, int(v))
		}
		sort.Ints(vids)
		var vParts []string
		for _, vid := range vids {
			vParts = append(vParts, fmt.Sprintf("VLAN %d (%d)", vid, vlanStats[uint16(vid)]))
		}
		lLines = append(lLines, "  802.1Q VLANs: "+strings.Join(vParts, ", "))
	}

	// ARP & ICMP
	if len(arpStats) > 0 {
		lLines = append(lLines, fmt.Sprintf("  ARP: Request=%d  Reply=%d  Other=%d",
			arpStats["Request"], arpStats["Reply"], arpStats["Other"]))
	}
	if len(icmpStats) > 0 {
		var iKeys []string
		for k := range icmpStats {
			iKeys = append(iKeys, k)
		}
		sort.Strings(iKeys)
		var iParts []string
		for _, k := range iKeys {
			iParts = append(iParts, fmt.Sprintf("%s=%d", k, icmpStats[k]))
		}
		lLines = append(lLines, "  ICMP: "+strings.Join(iParts, ", "))
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(lLines, "\n")))

	// TCP Flags & Handshake Completion
	flagLines := []string{
		sectionStyle.Render("TCP Flag Health"),
		fmt.Sprintf("  SYN: %d   SYN-ACK: %d   Handshake Ratio: %.1f%%   ACK: %d   PSH: %d   FIN: %d   RST: %d",
			tcpFlagCounts["SYN"],
			tcpFlagCounts["SYN-ACK"],
			tcpHandshakeRatio(),
			tcpFlagCounts["ACK"],
			tcpFlagCounts["PSH"],
			tcpFlagCounts["FIN"],
			tcpFlagCounts["RST"],
		),
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(flagLines, "\n")))

	// Top Destination Services
	svcs := topTalkers("service", m.talkerMetric, 10)
	svcLines := []string{
		sectionStyle.Render(fmt.Sprintf("Top Destination Services (by %s — press 'm' to switch)", m.talkerMetric.String())),
	}
	if len(svcs) == 0 {
		svcLines = append(svcLines, labelStyle.Render("  No tracked service traffic"))
	} else {
		svcLines = append(svcLines, fmt.Sprintf("  %-3s %-24s %10s %10s %8s", "#", "SERVICE", "BYTES", "PACKETS", "FLOWS"))
		for i, s := range svcs {
			svcLines = append(svcLines, fmt.Sprintf("  %-3d %-24s %10s %10d %8d",
				i+1, truncateStr(s.Key, 24), formatBytes(s.Bytes), s.Packets, s.Flows))
		}
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(svcLines, "\n")))

	return strings.Join(blocks, "\n")
}

// renderTopTalkers implements Tab 3: Conversations + Top Source/Dest IPs with metric switching.
func (m model) renderTopTalkers(w int) string {
	conns := make([]connection, 0, len(connectionTable))
	for _, c := range connectionTable {
		if c != nil {
			conns = append(conns, *c)
		}
	}
	if len(conns) == 0 {
		return panelStyle.Width(maxInt(w-2, 40)).Render(labelStyle.Render("No connection data available"))
	}

	switch m.talkerMetric {
	case metricPackets:
		sortConnections(conns, sortByPackets, true)
	default:
		sortConnections(conns, sortByBytes, true)
	}

	convLines := []string{
		sectionStyle.Render(fmt.Sprintf("Top Conversations (Metric: %s — press 'm' to cycle Bytes/Packets/Flows)", m.talkerMetric.String())),
		fmt.Sprintf("  %-3s %-23s %-23s %-5s %-8s %10s %8s", "#", "SOURCE", "DESTINATION", "PROTO", "STATE", "BYTES", "PKTS"),
	}
	limit := minInt(len(conns), 8)
	for i := 0; i < limit; i++ {
		c := conns[i]
		convLines = append(convLines, fmt.Sprintf("  %-3d %-23s %-23s %-5s %-8s %10s %8s",
			i+1,
			truncateStr(formatHostPort(c.srcAddr, c.srcPort), 23),
			truncateStr(formatHostPort(c.dstAddr, c.dstPort), 23),
			protocolName(c.protocol),
			c.stateLabel(),
			formatBytes(c.account.bytes),
			formatCount(c.account.packets),
		))
	}

	srcList := topTalkers("src", m.talkerMetric, 8)
	dstList := topTalkers("dst", m.talkerMetric, 8)

	srcBox := renderTalkerBox("Top Source IPs", srcList, maxInt((w-4)/2, 36))
	dstBox := renderTalkerBox("Top Destination IPs", dstList, maxInt((w-4)/2, 36))

	convPanel := panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(convLines, "\n"))
	if w >= 100 {
		return convPanel + "\n" + lipgloss.JoinHorizontal(lipgloss.Top, srcBox, " ", dstBox)
	}
	return convPanel + "\n" + renderTalkerBox("Top Source IPs", srcList, maxInt(w-2, 40)) + "\n" + renderTalkerBox("Top Destination IPs", dstList, maxInt(w-2, 40))
}

func renderTalkerBox(title string, list []talkerStat, boxWidth int) string {
	lines := []string{
		sectionStyle.Render(title),
		fmt.Sprintf("  %-3s %-24s %9s %7s %6s", "#", "IP", "BYTES", "PKTS", "FLOWS"),
	}
	for i, t := range list {
		lines = append(lines, fmt.Sprintf("  %-3d %-24s %9s %7s %6d",
			i+1,
			truncateStr(t.Key, 24),
			formatBytes(t.Bytes),
			formatCount(t.Packets),
			t.Flows,
		))
	}
	return panelStyle.Width(boxWidth).Render(strings.Join(lines, "\n"))
}

// renderFlowExplorer implements Tab 4: Aligned Flow Table, CIDR/Anomaly Filters & Flow Detail Drawer.
func (m model) renderFlowExplorer(w int) string {
	var blocks []string

	// Filter & sort status bar
	var chips []string
	if m.srcIPFilter != "" {
		chips = append(chips, "src:"+m.srcIPFilter)
	}
	if m.dstIPFilter != "" {
		chips = append(chips, "dst:"+m.dstIPFilter)
	}
	if m.srcPortFilter != "" {
		chips = append(chips, "sport:"+m.srcPortFilter)
	}
	if m.dstPortFilter != "" {
		chips = append(chips, "dport:"+m.dstPortFilter)
	}
	if m.protoFilter != "" {
		chips = append(chips, "proto:"+m.protoFilter)
	}
	if m.filterResetOnly {
		chips = append(chips, "[RST]")
	}
	if m.filterUnansweredOnly {
		chips = append(chips, "[NO-SYNACK]")
	}
	if m.filterAsymmetricOnly {
		chips = append(chips, "[1-WAY]")
	}
	if m.filterIPv6Only {
		chips = append(chips, "[IPv6]")
	}
	filterSummary := "none"
	if len(chips) > 0 {
		filterSummary = strings.Join(chips, " ")
	}
	dirArrow := "↓"
	if !m.sortDesc {
		dirArrow = "↑"
	}
	bar := fmt.Sprintf("%s %d/%d   %s %s %s   %s %s",
		sectionStyle.Render("Flows:"), len(m.filteredConns), len(connectionTable),
		labelStyle.Render("Sort:"), valueStyle.Render(m.sortField.String()+dirArrow),
		labelStyle.Render("|"),
		labelStyle.Render("Filters:"), filterSummary,
	)
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(truncateStr(bar, maxInt(w-6, 36))))

	// Inline filter editor when active
	if m.editing {
		filterLabels := []struct {
			field filterField
			name  string
			value string
		}{
			{srcIP, "Src IP/CIDR", m.srcIPFilter},
			{dstIP, "Dst IP/CIDR", m.dstIPFilter},
			{srcPort, "Src Port   ", m.srcPortFilter},
			{dstPort, "Dst Port   ", m.dstPortFilter},
			{proto, "Protocol   ", m.protoFilter},
		}
		var fLines []string
		fLines = append(fLines, sectionStyle.Render("Filter Editor (live — CIDR e.g. 192.168.68.0/24 supported)"))
		for _, f := range filterLabels {
			val := f.value
			if m.activeFilter == f.field {
				fLines = append(fLines, "  "+labelStyle.Render(f.name+": ")+selectedFilterStyle.Render(val+"▊"))
			} else {
				fLines = append(fLines, "  "+labelStyle.Render(f.name+": ")+filterChipStyle.Render(val))
			}
		}
		blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(fLines, "\n")))
	}

	// Flow table
	innerW := maxInt(w-4, 56)
	endpointW := clampInt((innerW-46)/2, 17, 28)

	hdr := fmt.Sprintf("%-*s %-*s %-5s %-8s %8s %8s %6s %6s %s",
		endpointW, "SOURCE",
		endpointW, "DESTINATION",
		"PROTO", "STATE", "C→S", "S→C", "PKTS", "DUR", "!",
	)
	tableLines := []string{
		labelStyle.Render(truncateStr(hdr, innerW)),
		strings.Repeat("─", minInt(innerW, lipgloss.Width(hdr))),
	}

	pageSize := m.flowPageSize()
	start := m.scrollPos
	if start > len(m.filteredConns) {
		start = len(m.filteredConns)
	}
	end := minInt(start+pageSize, len(m.filteredConns))

	if len(m.filteredConns) == 0 {
		tableLines = append(tableLines, labelStyle.Render("  No matching flows. Press 'c' to clear filters."))
	} else {
		for i := start; i < end; i++ {
			c := m.filteredConns[i]
			flag := " "
			if c.isReset() || c.isUnansweredSYN() {
				flag = "⚠"
			} else if c.isAsymmetric() {
				flag = "→"
			}
			row := fmt.Sprintf("%-*s %-*s %-5s %-8s %8s %8s %6s %6s %s",
				endpointW, truncateStr(formatHostPort(c.srcAddr, c.srcPort), endpointW),
				endpointW, truncateStr(formatHostPort(c.dstAddr, c.dstPort), endpointW),
				protocolName(c.protocol),
				c.stateLabel(),
				formatBytes(c.account.c2sBytes),
				formatBytes(c.account.s2cBytes),
				formatCount(c.account.packets),
				formatDurationShort(c.duration()),
				flag,
			)
			row = truncateStr(row, innerW)
			if i == m.selectedFlow {
				tableLines = append(tableLines, selectedRowStyle.Render(row))
			} else {
				tableLines = append(tableLines, colorizeFlowRow(row, c))
			}
		}
		tableLines = append(tableLines, labelStyle.Render(fmt.Sprintf("Showing %d-%d of %d (row %d)", start+1, end, len(m.filteredConns), m.selectedFlow+1)))
	}
	blocks = append(blocks, panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(tableLines, "\n")))

	// Flow detail drawer
	if m.showDetail && len(m.filteredConns) > 0 && m.selectedFlow < len(m.filteredConns) {
		blocks = append(blocks, m.renderFlowDetailDrawer(m.filteredConns[m.selectedFlow], w))
	}

	return strings.Join(blocks, "\n")
}

func colorizeFlowRow(row string, c connection) string {
	if c.isReset() {
		return dangerStyle.Render(row)
	}
	if c.isUnansweredSYN() {
		return warnStyle.Render(row)
	}
	return row
}

func (m model) renderFlowDetailDrawer(c connection, w int) string {
	avgMbps := 0.0
	if d := c.duration(); d > 0 {
		avgMbps = float64(c.account.bytes) * 8 / 1_000_000 / d.Seconds()
	}
	flags := "N/A (UDP)"
	if c.protocol == ipProtoTCP {
		flags = c.flagsSeen.String()
	}
	var notes []string
	if c.isReset() {
		notes = append(notes, dangerStyle.Render("RST observed"))
	}
	if c.isUnansweredSYN() {
		notes = append(notes, warnStyle.Render("Unanswered SYN (0 S→C packets)"))
	} else if c.isAsymmetric() {
		notes = append(notes, warnStyle.Render("One-way / asymmetric (0 S→C packets)"))
	}
	if len(notes) == 0 {
		notes = append(notes, okStyle.Render("Bidirectional"))
	}

	firstStr, lastStr := "n/a", "n/a"
	if !c.firstSeen.IsZero() {
		firstStr = c.firstSeen.UTC().Format("15:04:05.000 UTC")
	}
	if !c.lastSeen.IsZero() {
		lastStr = c.lastSeen.UTC().Format("15:04:05.000 UTC")
	}

	lines := []string{
		sectionStyle.Render("Flow Detail Drawer") + "  " + strings.Join(notes, "  •  "),
		fmt.Sprintf("  5-Tuple:   %s → %s  (%s)", formatHostPort(c.srcAddr, c.srcPort), formatHostPort(c.dstAddr, c.dstPort), formatService(c.protocol, c.dstPort)),
		fmt.Sprintf("  State:     %s   |   Flags: %s", c.stateLabel(), flags),
		fmt.Sprintf("  C → S:     %s (%d pkts)   |   S → C: %s (%d pkts)   |   Total: %s (%d pkts)",
			formatBytes(c.account.c2sBytes), c.account.c2sPackets,
			formatBytes(c.account.s2cBytes), c.account.s2cPackets,
			formatBytes(c.account.bytes), c.account.packets),
		fmt.Sprintf("  Timing:    %s → %s   |   Duration: %s   |   Avg Rate: %.3f Mbps",
			firstStr, lastStr, formatDurationShort(c.duration()), avgMbps),
		"  Wireshark: " + valueStyle.Render(c.wiresharkFilter()),
	}
	return panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(lines, "\n"))
}

// renderConnRates implements Tab 5: TCP & UDP Connection Creation Rates + Sparklines.
func (m model) renderConnRates(w int) string {
	dur := captureDuration()

	totalTCPConns := 0
	for _, c := range newTCPConnectionsCreated {
		totalTCPConns += c
	}
	tcpAvg := 0.0
	if dur > 0 {
		tcpAvg = float64(totalTCPConns) / dur.Seconds()
	}
	tcpPeak, tcpPeakSec := peakPerSecondInt(newTCPConnectionsCreated)

	totalUDPConns := 0
	for _, c := range udpConnectionsStats {
		totalUDPConns += c
	}
	udpAvg := 0.0
	if dur > 0 {
		udpAvg = float64(totalUDPConns) / dur.Seconds()
	}
	udpPeak, udpPeakSec := peakPerSecondInt(udpConnectionsStats)

	sparkWidth := clampInt(w-28, 16, 64)
	lines := []string{
		sectionStyle.Render("TCP Connections (SYN-initiated)"),
		fmt.Sprintf("  Total: %d   |   Avg/sec: %.2f   |   Peak/sec: %d (%s)", totalTCPConns, tcpAvg, tcpPeak, formatSecUTC(tcpPeakSec)),
		fmt.Sprintf("  Mid-stream packets (no SYN): %d", midStreamTCPPackets),
		fmt.Sprintf("  CPS Timeline: %s", renderSparkline(newTCPConnectionsCreated, sparkWidth)),
		"",
		sectionStyle.Render("UDP Connections"),
		fmt.Sprintf("  Total: %d   |   Avg/sec: %.2f   |   Peak/sec: %d (%s)", totalUDPConns, udpAvg, udpPeak, formatSecUTC(udpPeakSec)),
		fmt.Sprintf("  CPS Timeline: %s", renderSparkline(udpConnectionsStats, sparkWidth)),
	}
	return panelStyle.Width(maxInt(w-2, 40)).Render(strings.Join(lines, "\n"))
}

// Compatibility render helpers for direct unit tests or callers.
func (m model) renderPacketStats() string       { return m.renderOverview(m.contentWidth()) }
func (m model) renderProtocolStats() string     { return m.renderProtocols(m.contentWidth()) }
func (m model) renderConnStats() string         { return m.renderConnRates(m.contentWidth()) }
func (m model) renderTopConns() string          { return m.renderTopTalkers(m.contentWidth()) }
func (m model) renderTopSrc() string            { return m.renderTopTalkers(m.contentWidth()) }
func (m model) renderTopDst() string            { return m.renderTopTalkers(m.contentWidth()) }
func (m model) renderConnectionBrowser() string { return m.renderFlowExplorer(m.contentWidth()) }

func renderStatusCount(label string, count int, isDanger bool) string {
	txt := fmt.Sprintf("%s: %d", label, count)
	if count == 0 {
		return okStyle.Render(txt)
	}
	if isDanger {
		return dangerStyle.Render("⚠ " + txt)
	}
	return warnStyle.Render("• " + txt)
}

func formatPct(count, total int) string {
	if total <= 0 {
		return "0 (0.0%)"
	}
	return fmt.Sprintf("%d (%.1f%%)", count, float64(count)/float64(total)*100)
}

func formatSecUTC(sec int64) string {
	if sec <= 0 {
		return "n/a"
	}
	return time.Unix(sec, 0).UTC().Format("15:04:05Z")
}

func truncateStr(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(runes[:max-1]) + "…"
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
