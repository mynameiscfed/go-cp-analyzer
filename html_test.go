package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/google/gopacket"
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

func TestGenerateHTMLReportFromTestPcap(t *testing.T) {
	resetStats()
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

	requiredSubstrings := []string{
		"[fe80::e6f0:42ff:fe3a:1126]:5353",
		"[ff02::fb]:5353",
		`data-source-ip="fe80::e6f0:42ff:fe3a:1126"`,
		`data-source-port="5353"`,
		"Mid-stream TCP Packets (no SYN)",
		">146<",
		"<td>TCP</td>",
		`pageInfo.textContent = "Page 0 of 0"`,
	}
	for _, sub := range requiredSubstrings {
		if !strings.Contains(html, sub) {
			t.Errorf("expected generated HTML to contain %q", sub)
		}
	}

	if strings.Contains(html, "ZgotmplZ") {
		t.Errorf("generated HTML contains ZgotmplZ template escaping artifact")
	}

	// Ensure #connectionTable tbody renders protocol names (TCP/UDP) in the 3rd column, not raw 6/17.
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
