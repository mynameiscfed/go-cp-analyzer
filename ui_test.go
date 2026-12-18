package main

import (
	"net"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket/layers"
)

func TestTUIEmptyAndSubSecondRenderNoPanic(t *testing.T) {
	resetStats()
	m := initialModel()

	for _, render := range []string{
		m.renderPacketStats(),
		m.renderProtocolStats(),
		m.renderConnStats(),
		m.renderTopConns(),
		m.renderTopSrc(),
		m.renderTopDst(),
		m.renderConnectionBrowser(),
	} {
		if render == "" {
			t.Fatal("expected non-empty rendered output on empty capture")
		}
	}

	if !strings.Contains(m.renderConnStats(), "Mid-stream packets (no SYN):") {
		t.Fatalf("expected mid-stream transparency line in Connection Stats")
	}

	// Sub-second capture: 2 packets 500ms apart -> 4.00 pps, jumbo bucket > 1518
	base := time.Unix(1700000010, 100_000_000)
	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	udp := &layers.UDP{SrcPort: 1000, DstPort: 2000}
	_ = udp.SetNetworkLayerForChecksum(ip)

	processPacket(buildPacket(t, base, 100, eth, ip, udp))
	processPacket(buildPacket(t, base.Add(500*time.Millisecond), 10000, eth, ip, udp))

	m = initialModel()
	pktView := m.renderPacketStats()
	if !strings.Contains(pktView, "4.00") {
		t.Fatalf("expected 4.00 pps in packet stats, got:\n%s", pktView)
	}
	if !strings.Contains(pktView, "> 1518") || strings.Contains(pktView, "≤ 9000") {
		t.Fatalf("expected '> 1518' bucket label without '≤ 9000', got:\n%s", pktView)
	}
}

func TestTUIFilterEditingAndKeyHandling(t *testing.T) {
	resetStats()
	base := time.Unix(1700000020, 0)

	eth4 := makeEthLayer(layers.EthernetTypeIPv4)
	ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 168, 1, 5), DstIP: net.IPv4(8, 8, 8, 8)}
	tcp := &layers.TCP{SrcPort: 50000, DstPort: 443, SYN: true}
	_ = tcp.SetNetworkLayerForChecksum(ip4)
	processPacket(buildPacket(t, base, 74, eth4, ip4, tcp))

	eth6 := makeEthLayer(layers.EthernetTypeIPv6)
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("fe80::1"), DstIP: net.ParseIP("ff02::fb")}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(ip6)
	processPacket(buildPacket(t, base.Add(time.Millisecond), 90, eth6, ip6, udp))

	m := initialModel()
	m.activeTab = 6 // Connection Browser

	// Enter edit mode
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(model)
	if !m.editing || cmd != nil {
		t.Fatalf("expected edit mode active with nil cmd")
	}

	// Pressing 'q' while editing srcIP must NOT quit and must NOT pollute srcIPFilter
	next, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m = next.(model)
	if cmd != nil {
		t.Fatalf("expected 'q' while editing not to quit")
	}
	if m.srcIPFilter != "" {
		t.Fatalf("expected 'q' not appended to srcIPFilter, got %q", m.srcIPFilter)
	}

	// Special keys like Tab and PgUp must NOT be appended to srcIPFilter
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = next.(model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgUp})
	m = next.(model)
	if m.srcIPFilter != "" {
		t.Fatalf("expected special keys ignored in srcIPFilter, got %q", m.srcIPFilter)
	}

	// Typing "fe80" filters live, and backspace trims safely
	for _, r := range "fe80" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(model)
	}
	if len(m.filteredConns) != 1 || m.filteredConns[0].protocol != ipProtoUDP {
		t.Fatalf("expected live filter to match 1 IPv6 UDP flow, got %d", len(m.filteredConns))
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m = next.(model)
	if m.srcIPFilter != "fe8" {
		t.Fatalf("expected backspace to leave 'fe8', got %q", m.srcIPFilter)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	m = next.(model)

	// Esc exits edit mode and keeps filters applied
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(model)
	if m.editing || len(m.filteredConns) != 1 {
		t.Fatalf("expected Esc to exit edit mode keeping 1 filtered conn, editing=%v len=%d", m.editing, len(m.filteredConns))
	}

	// Check bracketed IPv6 rendering
	browserView := m.renderConnectionBrowser()
	if !strings.Contains(browserView, "[fe80::1]:5353") {
		t.Fatalf("expected bracketed IPv6 in Connection Browser, got:\n%s", browserView)
	}

	// Backspace and protocol filter checks ("TCP", "udp", "6", "17")
	m.srcIPFilter = ""
	for _, tc := range []struct {
		filter string
		proto  uint8
	}{
		{"TCP", ipProtoTCP},
		{"udp", ipProtoUDP},
		{"6", ipProtoTCP},
		{"17", ipProtoUDP},
	} {
		m.protoFilter = tc.filter
		m.applyFilters()
		if len(m.filteredConns) != 1 || m.filteredConns[0].protocol != tc.proto {
			t.Fatalf("proto filter %q failed: got %d conns", tc.filter, len(m.filteredConns))
		}
	}

	// ctrl+c always quits, and 'q' when not editing quits
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil {
		t.Fatal("expected ctrl+c to return quit cmd")
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("expected 'q' when not editing to return quit cmd")
	}
}
