package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket/layers"
)

func TestTUIResponsiveAllTabsOnEmptyAndSubSecond(t *testing.T) {
	resetStats()
	m := initialModel()

	// Test both 80x24 narrow SSH terminal and 140x40 wide terminal across all 5 tabs + help overlay.
	for _, dims := range [][2]int{{80, 24}, {140, 40}} {
		next, _ := m.Update(tea.WindowSizeMsg{Width: dims[0], Height: dims[1]})
		m = next.(model)
		for tab := 0; tab < len(m.tabs); tab++ {
			m.activeTab = tab
			if out := m.View(); out == "" {
				t.Fatalf("empty view on tab %d at %dx%d", tab, dims[0], dims[1])
			}
		}
		m.showHelp = true
		if out := m.View(); !strings.Contains(out, "Keyboard Shortcuts") {
			t.Fatalf("expected help overlay text at %dx%d", dims[0], dims[1])
		}
		m.showHelp = false
	}

	if !strings.Contains(m.renderConnStats(), "Mid-stream packets (no SYN): 0") {
		t.Fatalf("expected mid-stream transparency line in Conn Rates")
	}

	// Sub-second capture: 2 packets 500ms apart -> 4.00 avg pps, jumbo bucket > 1518
	base := time.Unix(1700000010, 100_000_000)
	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	udp := &layers.UDP{SrcPort: 1000, DstPort: 2000}
	_ = udp.SetNetworkLayerForChecksum(ip)

	processPacket(buildPacket(t, base, 100, eth, ip, udp))
	processPacket(buildPacket(t, base.Add(500*time.Millisecond), 10000, eth, ip, udp))

	m = initialModel()
	overview := m.renderOverview(100)
	if !strings.Contains(overview, "4.00 avg") {
		t.Fatalf("expected 4.00 avg pps in Overview, got:\n%s", overview)
	}
	if !strings.Contains(overview, "> 1518") || strings.Contains(overview, "≤ 9000") {
		t.Fatalf("expected '> 1518' bucket label without '≤ 9000', got:\n%s", overview)
	}
}

func TestTUIFlowExplorerFilteringCIDRAnomaliesSortingAndDetail(t *testing.T) {
	resetStats()
	base := time.Unix(1700000020, 0)

	eth4 := makeEthLayer(layers.EthernetTypeIPv4)
	// Flow 1: TCP with RST
	ip4a := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 168, 1, 5), DstIP: net.IPv4(8, 8, 8, 8)}
	tcpSyn := &layers.TCP{SrcPort: 50000, DstPort: 443, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ip4a)
	processPacket(buildPacket(t, base, 74, eth4, ip4a, tcpSyn))
	tcpRst := &layers.TCP{SrcPort: 50000, DstPort: 443, RST: true, ACK: true}
	_ = tcpRst.SetNetworkLayerForChecksum(ip4a)
	processPacket(buildPacket(t, base.Add(20*time.Millisecond), 60, eth4, ip4a, tcpRst))

	// Flow 2: IPv6 UDP
	eth6 := makeEthLayer(layers.EthernetTypeIPv6)
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("fe80::1"), DstIP: net.ParseIP("ff02::fb")}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(ip6)
	processPacket(buildPacket(t, base.Add(time.Millisecond), 200, eth6, ip6, udp))

	m := initialModel()
	m.activeTab = 3 // 4:Flow Explorer

	// Enter filter edit mode with '/'
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	m = next.(model)
	if !m.editing {
		t.Fatal("expected '/' to enter filter edit mode")
	}

	// 'q' while editing srcIP must NOT quit and must NOT pollute srcIPFilter
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m = next.(model)
	if cmd != nil || m.srcIPFilter != "" {
		t.Fatalf("expected 'q' while editing not to quit or pollute srcIPFilter (%q)", m.srcIPFilter)
	}

	// PgUp must NOT pollute srcIPFilter
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	m = next.(model)
	if m.srcIPFilter != "" {
		t.Fatalf("expected PgUp ignored in srcIPFilter, got %q", m.srcIPFilter)
	}

	// Type CIDR "192.168.1.0/24" live
	for _, r := range "192.168.1.0/24" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
	}
	if len(m.filteredConns) != 1 || m.filteredConns[0].protocol != ipProtoTCP {
		t.Fatalf("expected CIDR filter to match 1 TCP flow, got %d", len(m.filteredConns))
	}

	// Esc exits edit mode keeping filtered results
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(model)
	if m.editing || len(m.filteredConns) != 1 {
		t.Fatalf("expected Esc to exit edit mode keeping 1 flow")
	}

	// Open Flow Detail Drawer with Enter and verify Wireshark filter appears
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)
	view := m.renderFlowExplorer(120)
	if !m.showDetail || !strings.Contains(view, "Flow Detail Drawer") || !strings.Contains(view, "tcp.port == 50000") {
		t.Fatalf("expected Flow Detail Drawer with Wireshark filter, got:\n%s", view)
	}

	// Clear filters with 'c'
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(model)
	if len(m.filteredConns) != 2 {
		t.Fatalf("expected 'c' to clear filters and show 2 flows, got %d", len(m.filteredConns))
	}

	// Anomaly quick toggles: 'r' (RSTs) and '6' (IPv6)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	m = next.(model)
	if len(m.filteredConns) != 1 || !m.filteredConns[0].isReset() {
		t.Fatalf("expected 'r' toggle to isolate RST flow, got %d", len(m.filteredConns))
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m = next.(model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'6'}})
	m = next.(model)
	if len(m.filteredConns) != 1 || !m.filteredConns[0].isIPv6() {
		t.Fatalf("expected '6' toggle to isolate IPv6 flow, got %d", len(m.filteredConns))
	}
	if !strings.Contains(m.renderFlowExplorer(120), "[fe80::1]:5353") {
		t.Fatalf("expected bracketed IPv6 in Flow Explorer")
	}

	// Sort toggle & metric cycle
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'s'}})
	m = next.(model)
	if m.sortField == sortByBytes {
		t.Fatal("expected 's' to cycle sort field")
	}
	m.activeTab = 2
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'m'}})
	m = next.(model)
	if m.talkerMetric != metricPackets {
		t.Fatalf("expected 'm' to cycle metric to Packets, got %v", m.talkerMetric)
	}

	// CSV export helper
	csvPath := filepath.Join(t.TempDir(), "flows.csv")
	if err := exportFlowsCSV(csvPath, m.filteredConns); err != nil {
		t.Fatalf("exportFlowsCSV failed: %v", err)
	}
	raw, err := os.ReadFile(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "wireshark_filter") || !strings.Contains(string(raw), "fe80::1") {
		t.Fatalf("unexpected CSV output:\n%s", string(raw))
	}

	// ctrl+c and 'q' when not editing quit
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("expected ctrl+c to return quit cmd")
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("expected 'q' when not editing to return quit cmd")
	}
}
