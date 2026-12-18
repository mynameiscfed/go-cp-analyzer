package main

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func TestGenerateHTMLReportEmptyCapture(t *testing.T) {
	resetStats()
	outPath := filepath.Join(t.TempDir(), "empty.html")
	if err := generateHTMLReport(outPath); err != nil {
		t.Fatalf("generateHTMLReport failed on empty capture: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	if !strings.Contains(html, "0 bytes") {
		t.Fatalf("expected '0 bytes' average packet size on empty capture")
	}
	if !strings.Contains(html, `pageInfo.textContent = "Page 0 of 0"`) {
		t.Fatalf("expected zero-result pagination guard in HTML script")
	}
}

func TestGenerateHTMLReportSyntheticIPv6AndAnomalies(t *testing.T) {
	resetStats()
	captureFile = "synthetic.pcap"
	base := time.Unix(1700000100, 0)

	eth4 := makeEthLayer(layers.EthernetTypeIPv4)
	ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 168, 1, 10), DstIP: net.IPv4(93, 184, 216, 34)}
	tcpSyn := &layers.TCP{SrcPort: 50001, DstPort: 443, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ip4)
	processPacket(buildPacket(t, base, 60, eth4, ip4, tcpSyn))

	tcpMid := &layers.TCP{SrcPort: 50002, DstPort: 80, ACK: true}
	_ = tcpMid.SetNetworkLayerForChecksum(ip4)
	processPacket(buildPacket(t, base.Add(100*time.Millisecond), 70, eth4, ip4, tcpMid))

	eth6 := makeEthLayer(layers.EthernetTypeIPv6)
	ip6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("fe80::e6f0:42ff:fe3a:1126"), DstIP: net.ParseIP("ff02::fb")}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(ip6)
	processPacket(buildPacket(t, base.Add(500*time.Millisecond), 90, eth6, ip6, udp))

	outPath := filepath.Join(t.TempDir(), "synthetic.html")
	if err := generateHTMLReport(outPath); err != nil {
		t.Fatalf("generateHTMLReport failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)

	required := []string{
		"Health &amp; Anomalies",
		"Top Services / Destination Ports",
		"[fe80::e6f0:42ff:fe3a:1126]:5353",
		"[ff02::fb]:5353",
		`data-source-ip="fe80::e6f0:42ff:fe3a:1126"`,
		`data-source-port="5353"`,
		`data-preset="reset"`,
		`data-preset="unanswered"`,
		`data-preset="asymmetric"`,
		"443/TCP (HTTPS)",
		"5353/UDP (mDNS)",
		"<td>TCP</td>",
		"<td>UDP</td>",
		`pageInfo.textContent = "Page 0 of 0"`,
	}
	for _, sub := range required {
		if !strings.Contains(html, sub) {
			t.Errorf("expected synthetic HTML to contain %q", sub)
		}
	}
	if strings.Contains(html, "ZgotmplZ") {
		t.Errorf("synthetic HTML contains ZgotmplZ template escaping artifact")
	}
}

func TestGenerateHTMLReportFromTestPcap(t *testing.T) {
	if _, err := os.Stat("test.pcap"); os.IsNotExist(err) {
		t.Skip("test.pcap not present")
	}

	resetStats()
	captureFile = "test.pcap"
	handle, err := pcap.OpenOffline("test.pcap")
	if err != nil {
		t.Fatalf("failed to open test.pcap: %v", err)
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		processPacket(packet)
	}

	outPath := filepath.Join(t.TempDir(), "report.html")
	if err := generateHTMLReport(outPath); err != nil {
		t.Fatalf("generateHTMLReport failed: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)

	for _, sub := range []string{
		"Health &amp; Anomalies",
		"Top Services / Destination Ports",
		"Mid-stream TCP Packets (no SYN)",
		`data-preset="reset"`,
		`pageInfo.textContent = "Page 0 of 0"`,
	} {
		if !strings.Contains(html, sub) {
			t.Errorf("expected generated HTML to contain %q", sub)
		}
	}

	if strings.Contains(html, "ZgotmplZ") {
		t.Errorf("generated HTML contains ZgotmplZ template escaping artifact")
	}

	tbodyStart := strings.Index(html, "<tbody>")
	tbodyEnd := strings.Index(html, "</tbody>")
	if tbodyStart == -1 || tbodyEnd == -1 || tbodyEnd <= tbodyStart {
		t.Fatalf("could not locate <tbody> in generated HTML")
	}
	tbody := html[tbodyStart:tbodyEnd]
	rowRe := regexp.MustCompile(`(?s)<tr[^>]*>\s*<td>[^<]*</td>\s*<td>[^<]*</td>\s*<td>([^<]*)</td>`)
	matches := rowRe.FindAllStringSubmatch(tbody, -1)
	if len(matches) == 0 {
		t.Fatalf("expected connection rows in <tbody>")
	}
	for _, m := range matches {
		if m[1] == "6" || m[1] == "17" {
			t.Errorf("expected protocol name instead of raw %q in #connectionTable", m[1])
		}
	}

	mbpsRe := regexp.MustCompile(`\d+\.\d{2} Mbps`)
	if !mbpsRe.MatchString(html) {
		t.Errorf("expected 2-decimal throughput formatted as '*.** Mbps'")
	}
}
