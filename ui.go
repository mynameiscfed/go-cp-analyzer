package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

var (
	// Modern minimalist color palette
	background = lipgloss.Color("#1E1E1E") // Dark background
	text       = lipgloss.Color("#FFFFFF") // White text
	accent     = lipgloss.Color("#00B4D8") // Bright cyan accent

	// Global background style
	backgroundStyle = lipgloss.NewStyle().
			Background(background).
			Padding(1, 2)

	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(text).
			Background(background).
			Padding(0, 2).
			MarginBottom(1)

	// Menu bar styles
	menuBarStyle = lipgloss.NewStyle().
			Background(background).
			Padding(0, 1).
			MarginBottom(1)

	tabStyle = lipgloss.NewStyle().
			Padding(0, 2).
			MarginRight(1).
			Foreground(text).
			Background(background)

	activeTabStyle = lipgloss.NewStyle().
			Padding(0, 2).
			MarginRight(1).
			Foreground(text).
			Background(accent).
			Bold(true)

	tableStyle = lipgloss.NewStyle().
			BorderStyle(lipgloss.RoundedBorder()).
			BorderForeground(accent).
			Background(background).
			Padding(1, 2).
			MarginTop(1)

	headerStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(accent).
			MarginBottom(1)

	sectionStyle = lipgloss.NewStyle().
			Foreground(accent).
			Bold(true).
			MarginBottom(1)

	selectedStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(text).
			Background(accent).
			Padding(0, 1)

	filterStyle = lipgloss.NewStyle().
			Foreground(text).
			Background(background).
			Padding(0, 1)

	metricStyle = lipgloss.NewStyle().
			Background(background).
			Foreground(text).
			Padding(0, 1)

	scrollIndicatorStyle = lipgloss.NewStyle().
				Foreground(text).
				Italic(true)

	metricValueStyle = lipgloss.NewStyle().
				Background(background).
				Foreground(accent).
				Bold(false)

	metricLabelStyle = lipgloss.NewStyle().
				Foreground(text)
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
	activeTab     int
	tabs          []string
	activeFilter  filterField
	srcIPFilter   string
	dstIPFilter   string
	srcPortFilter string
	dstPortFilter string
	protoFilter   string
	filteredConns []connection
	editing       bool
	scrollPos     int // Current scroll position for connections list
}

func initialModel() model {
	return model{
		tabs: []string{
			"Packet Stats",
			"Protocol Stats",
			"Connection Stats",
			"Top Connections",
			"Top Source IPs",
			"Top Dest IPs",
			"Connection Browser",
		},
		activeTab:     0,
		filteredConns: getInitialConnections(),
	}
}

func getInitialConnections() []connection {
	sorted := sortedConnections()
	conns := make([]connection, 0, len(sorted))
	for _, conn := range sorted {
		conns = append(conns, *conn)
	}
	return conns
}

func (m model) Init() tea.Cmd {
	return nil
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c":
			return m, tea.Quit
		case "q":
			if !m.editing {
				return m, tea.Quit
			}
			// Allow 'q' to be typed when editing filter text (e.g. protocol).
			if m.activeFilter == proto {
				m.protoFilter += "q"
				m.applyFilters()
				m.scrollPos = 0
			}
		case "left":
			if !m.editing && m.activeTab > 0 {
				m.activeTab--
			}
		case "right":
			if !m.editing && m.activeTab < len(m.tabs)-1 {
				m.activeTab++
			}
		case "up":
			if m.activeTab == 6 { // Connection Browser tab
				if m.editing {
					if m.activeFilter > srcIP {
						m.activeFilter--
					}
				} else if m.scrollPos > 0 {
					m.scrollPos--
				}
			}
		case "down":
			if m.activeTab == 6 { // Connection Browser tab
				if m.editing {
					if m.activeFilter < proto {
						m.activeFilter++
					}
				} else {
					maxScroll := len(m.filteredConns) - 10 // Show 10 connections at a time
					if m.scrollPos < maxScroll {
						m.scrollPos++
					}
				}
			}
		case "enter":
			if m.activeTab == 6 { // Connection Browser tab
				m.editing = !m.editing
				if !m.editing {
					m.applyFilters()
					m.scrollPos = 0
				}
			}
		case "esc":
			if m.editing {
				m.editing = false
				m.applyFilters()
				m.scrollPos = 0
			}
		case "backspace":
			if m.editing {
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
					m.scrollPos = 0
				}
			}
		default:
			if m.editing && msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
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
					m.scrollPos = 0
				}
			}
		}
	}
	return m, nil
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

func isIPFilterRune(r rune) bool {
	return isASCIIDigit(r) || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '.' || r == ':' || r == '[' || r == ']'
}

func (m *model) applyFilters() {
	sorted := sortedConnections()
	filtered := make([]connection, 0, len(sorted))
	for _, conn := range sorted {
		if m.matchesFilters(*conn) {
			filtered = append(filtered, *conn)
		}
	}
	m.filteredConns = filtered
}

func (m *model) matchesFilters(conn connection) bool {
	if m.srcIPFilter != "" {
		f := strings.ToLower(strings.Trim(m.srcIPFilter, "[]"))
		if f != "" && !strings.Contains(strings.ToLower(conn.srcAddr.String()), f) {
			return false
		}
	}
	if m.dstIPFilter != "" {
		f := strings.ToLower(strings.Trim(m.dstIPFilter, "[]"))
		if f != "" && !strings.Contains(strings.ToLower(conn.dstAddr.String()), f) {
			return false
		}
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
	s := strings.Builder{}

	// Title
	s.WriteString(titleStyle.Render("Go Captured Packet Analyzer"))
	s.WriteString("\n")

	// Menu bar
	menuBar := strings.Builder{}
	menuBar.WriteString(menuBarStyle.Render(""))
	for i, tab := range m.tabs {
		if i == m.activeTab {
			menuBar.WriteString(activeTabStyle.Render(tab))
		} else {
			menuBar.WriteString(tabStyle.Render(tab))
		}
	}
	menuBar.WriteString(menuBarStyle.Render(""))
	s.WriteString(menuBar.String())
	s.WriteString("\n\n")

	// Content based on active tab
	switch m.activeTab {
	case 0:
		s.WriteString(m.renderPacketStats())
	case 1:
		s.WriteString(m.renderProtocolStats())
	case 2:
		s.WriteString(m.renderConnStats())
	case 3:
		s.WriteString(m.renderTopConns())
	case 4:
		s.WriteString(m.renderTopSrc())
	case 5:
		s.WriteString(m.renderTopDst())
	case 6:
		s.WriteString(m.renderConnectionBrowser())
	}

	return backgroundStyle.Render(s.String())
}

func (m model) renderConnectionBrowser() string {
	var content []string

	// Header with enterprise styling
	content = append(content, sectionStyle.Render("Connection Browser"))
	content = append(content, "")

	// Filters section with improved visual hierarchy
	content = append(content, headerStyle.Render("Filters"))
	content = append(content, metricLabelStyle.Render("Press Enter to edit, Enter/Esc to finish (filters update live)"))
	content = append(content, "")

	filterLabels := []struct {
		field filterField
		name  string
		value string
	}{
		{srcIP, "Source IP", m.srcIPFilter},
		{dstIP, "Destination IP", m.dstIPFilter},
		{srcPort, "Source Port", m.srcPortFilter},
		{dstPort, "Destination Port", m.dstPortFilter},
		{proto, "Protocol", m.protoFilter},
	}

	for _, f := range filterLabels {
		line := metricLabelStyle.Render(f.name + ": ")
		if m.activeFilter == f.field {
			if m.editing {
				line += selectedStyle.Render(f.value + "▊")
			} else {
				line += selectedStyle.Render(f.value)
			}
		} else {
			line += filterStyle.Render(f.value)
		}
		content = append(content, line)
	}

	content = append(content, "")
	content = append(content, metricStyle.Render(fmt.Sprintf("Showing %d connections", len(m.filteredConns))))
	content = append(content, "")

	// Connections table header with improved styling
	content = append(content, headerStyle.Render("Active Connections"))
	content = append(content, metricLabelStyle.Render("Source IP:Port → Destination IP:Port (Proto) [Bytes/Packets]"))
	content = append(content, strings.Repeat("─", 70))

	// Calculate visible range
	start := m.scrollPos
	if start > len(m.filteredConns) {
		start = len(m.filteredConns)
	}
	end := start + 10
	if end > len(m.filteredConns) {
		end = len(m.filteredConns)
	}

	// Render visible connections with improved formatting
	for i := start; i < end; i++ {
		conn := m.filteredConns[i]
		line := fmt.Sprintf("%d. %s → %s (%s) [%d/%d]",
			i+1,
			formatHostPort(conn.srcAddr, conn.srcPort),
			formatHostPort(conn.dstAddr, conn.dstPort),
			protocolName(conn.protocol),
			conn.account.bytes,
			conn.account.packets)
		content = append(content, metricStyle.Render(line))
	}

	// Add scroll indicator with improved styling
	if len(m.filteredConns) > 10 {
		content = append(content, "")
		content = append(content, scrollIndicatorStyle.Render(fmt.Sprintf("Showing entries %d-%d of %d (Use ↑↓ to scroll)",
			start+1, end, len(m.filteredConns))))
	}

	return tableStyle.Render(strings.Join(content, "\n"))
}

func (m model) renderPacketStats() string {
	var stats []string
	stats = append(stats, sectionStyle.Render("Packet Distribution"))
	stats = append(stats, "")

	// Sort packetLengthStats
	var keys []int
	for k := range packetLengthStats {
		keys = append(keys, k)
	}
	sort.Ints(keys)

	// Find max count for scaling
	maxCount := 0
	for _, count := range packetLengthStats {
		if count > maxCount {
			maxCount = count
		}
	}

	// Calculate bar width (max 50 characters)
	barWidth := 50
	if maxCount == 0 {
		maxCount = 1 // Prevent division by zero
	}

	// Render histogram
	for _, k := range keys {
		count := packetLengthStats[k]
		barLength := (count * barWidth) / maxCount
		bar := strings.Repeat("█", barLength)
		stats = append(stats, metricStyle.Render(fmt.Sprintf("%-7s: %-6d %s", formatPacketSizeBucket(k), count, bar)))
	}

	stats = append(stats, "")
	stats = append(stats, sectionStyle.Render("Performance Metrics"))
	stats = append(stats, "")

	var avgPacketSize int64
	if totalPackets > 0 {
		avgPacketSize = totalBytes / int64(totalPackets)
	}

	dur := captureDuration()
	packetRate := 0.0
	avgThroughputMbps := 0.0
	if dur > 0 {
		secs := dur.Seconds()
		packetRate = float64(totalPackets) / secs
		avgThroughputMbps = float64(totalBytes) * 8 / 1_000_000 / secs
	}

	// Render metrics with improved formatting
	stats = append(stats, metricLabelStyle.Render("Total Packets: ")+metricValueStyle.Render(fmt.Sprintf("%d", totalPackets)))
	stats = append(stats, metricLabelStyle.Render("Average Packet Size: ")+metricValueStyle.Render(fmt.Sprintf("%d bytes", avgPacketSize)))
	stats = append(stats, metricLabelStyle.Render("Average Packets/Second: ")+metricValueStyle.Render(fmt.Sprintf("%.2f", packetRate)))
	stats = append(stats, metricLabelStyle.Render("Average Throughput: ")+metricValueStyle.Render(fmt.Sprintf("%.2f Mbps", avgThroughputMbps)))

	return tableStyle.Render(strings.Join(stats, "\n"))
}

func (m model) renderProtocolStats() string {
	var stats []string
	stats = append(stats, sectionStyle.Render("Protocol Statistics"))
	stats = append(stats, "")

	stats = append(stats, metricLabelStyle.Render("Ethernet packets: ")+metricValueStyle.Render(fmt.Sprintf("%d", ethernetStats["count"])))
	stats = append(stats, metricLabelStyle.Render("TCP packets: ")+metricValueStyle.Render(fmt.Sprintf("%d", tcpStats["count"])))
	stats = append(stats, metricLabelStyle.Render("UDP packets: ")+metricValueStyle.Render(fmt.Sprintf("%d", udpStats["count"])))
	stats = append(stats, metricLabelStyle.Render("Non-Ethernet packets: ")+metricValueStyle.Render(fmt.Sprintf("%d", ethernetStats["countErr"])))

	// Sort protocols
	var protocols []string
	for p := range etherType {
		protocols = append(protocols, p)
	}
	sort.Strings(protocols)

	for _, p := range protocols {
		stats = append(stats, metricLabelStyle.Render(p+": ")+metricValueStyle.Render(fmt.Sprintf("%d", etherType[p])))
	}

	return tableStyle.Render(strings.Join(stats, "\n"))
}

func (m model) renderConnStats() string {
	var stats []string
	stats = append(stats, sectionStyle.Render("Connection Statistics"))
	stats = append(stats, "")

	dur := captureDuration()

	// TCP stats
	totalTCPConns := 0
	maxTCPConnsSec := 0
	for _, j := range newTCPConnectionsCreated {
		totalTCPConns += j
		if j > maxTCPConnsSec {
			maxTCPConnsSec = j
		}
	}
	tcpConnsPerSecond := 0.0
	if dur > 0 {
		tcpConnsPerSecond = float64(totalTCPConns) / dur.Seconds()
	}

	// UDP stats
	totalUDPConns := 0
	maxUDPConnsSec := 0
	for _, j := range udpConnectionsStats {
		totalUDPConns += j
		if j > maxUDPConnsSec {
			maxUDPConnsSec = j
		}
	}
	udpConnsPerSecond := 0.0
	if dur > 0 {
		udpConnsPerSecond = float64(totalUDPConns) / dur.Seconds()
	}

	stats = append(stats, headerStyle.Render("TCP Connections:"))
	stats = append(stats, metricLabelStyle.Render("  Total: ")+metricValueStyle.Render(fmt.Sprintf("%d", totalTCPConns)))
	stats = append(stats, metricLabelStyle.Render("  Average per second: ")+metricValueStyle.Render(fmt.Sprintf("%.2f", tcpConnsPerSecond)))
	stats = append(stats, metricLabelStyle.Render("  Peak per second: ")+metricValueStyle.Render(fmt.Sprintf("%d", maxTCPConnsSec)))
	stats = append(stats, metricLabelStyle.Render("  Mid-stream packets (no SYN): ")+metricValueStyle.Render(fmt.Sprintf("%d", midStreamTCPPackets)))

	stats = append(stats, "")
	stats = append(stats, headerStyle.Render("UDP Connections:"))
	stats = append(stats, metricLabelStyle.Render("  Total: ")+metricValueStyle.Render(fmt.Sprintf("%d", totalUDPConns)))
	stats = append(stats, metricLabelStyle.Render("  Average per second: ")+metricValueStyle.Render(fmt.Sprintf("%.2f", udpConnsPerSecond)))
	stats = append(stats, metricLabelStyle.Render("  Peak per second: ")+metricValueStyle.Render(fmt.Sprintf("%d", maxUDPConnsSec)))

	return tableStyle.Render(strings.Join(stats, "\n"))
}

func (m model) renderTopConns() string {
	conns := sortedConnections()
	if len(conns) < 1 {
		return metricStyle.Render("No connection data available")
	}

	var stats []string
	stats = append(stats, sectionStyle.Render("Top Connections by Bytes"))
	stats = append(stats, "")

	n := 10
	if len(conns) < n {
		n = len(conns)
	}

	for i := 0; i < n; i++ {
		conn := conns[i]
		line := fmt.Sprintf("%d. %s → %s (%d bytes, %d packets)",
			i+1,
			formatHostPort(conn.srcAddr, conn.srcPort),
			formatHostPort(conn.dstAddr, conn.dstPort),
			conn.account.bytes,
			conn.account.packets)
		stats = append(stats, metricStyle.Render(line))
	}

	stats = append(stats, "")
	stats = append(stats, scrollIndicatorStyle.Render(fmt.Sprintf("Showing entries 1-%d of %d", n, len(conns))))

	return tableStyle.Render(strings.Join(stats, "\n"))
}

func (m model) renderTopSrc() string {
	if len(connectionTable) < 1 {
		return metricStyle.Render("No connection data available")
	}

	var stats []string
	stats = append(stats, sectionStyle.Render("Top Source IP Addresses"))
	stats = append(stats, "")

	// Count source IPs
	ipCounts := make(map[string]int)
	for _, conn := range connectionTable {
		if conn != nil {
			ipCounts[conn.srcAddr.String()]++
		}
	}

	// Sort IPs by count with deterministic tie-breaker
	type ipCount struct {
		ip    string
		count int
	}
	var ips []ipCount
	for ip, count := range ipCounts {
		ips = append(ips, ipCount{ip, count})
	}
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].count != ips[j].count {
			return ips[i].count > ips[j].count
		}
		return ips[i].ip < ips[j].ip
	})

	// Take top 10
	n := 10
	if len(ips) < n {
		n = len(ips)
	}

	for i := 0; i < n; i++ {
		line := fmt.Sprintf("%d. %s (%d connections)",
			i+1,
			ips[i].ip,
			ips[i].count)
		stats = append(stats, metricStyle.Render(line))
	}

	return tableStyle.Render(strings.Join(stats, "\n"))
}

func (m model) renderTopDst() string {
	if len(connectionTable) < 1 {
		return metricStyle.Render("No connection data available")
	}

	var stats []string
	stats = append(stats, sectionStyle.Render("Top Destination IP Addresses"))
	stats = append(stats, "")

	// Count destination IPs
	ipCounts := make(map[string]int)
	for _, conn := range connectionTable {
		if conn != nil {
			ipCounts[conn.dstAddr.String()]++
		}
	}

	// Sort IPs by count with deterministic tie-breaker
	type ipCount struct {
		ip    string
		count int
	}
	var ips []ipCount
	for ip, count := range ipCounts {
		ips = append(ips, ipCount{ip, count})
	}
	sort.Slice(ips, func(i, j int) bool {
		if ips[i].count != ips[j].count {
			return ips[i].count > ips[j].count
		}
		return ips[i].ip < ips[j].ip
	})

	// Take top 10
	n := 10
	if len(ips) < n {
		n = len(ips)
	}

	for i := 0; i < n; i++ {
		line := fmt.Sprintf("%d. %s (%d connections)",
			i+1,
			ips[i].ip,
			ips[i].count)
		stats = append(stats, metricStyle.Render(line))
	}

	return tableStyle.Render(strings.Join(stats, "\n"))
}
