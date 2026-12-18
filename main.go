package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

var (
	pFile                    = flag.String("r", "", "pcap `file name` ")
	htmlOut                  = flag.String("html-out", "", "output HTML report to `file`")
	totalBytes               int64
	totalPackets             int
	hasPacketTime            bool
	firstPacketTime          time.Time
	lastPacketTime           time.Time
	packetLengthStats        = make(map[int]int)
	ppsStats                 = make(map[int64]int)
	ethernetStats            = make(map[string]int)
	etherType                = make(map[string]int)
	tcpStats                 = make(map[string]int)
	udpStats                 = make(map[string]int)
	connectionTable          = make(connTable)
	newTCPConnectionsCreated = make(map[int64]int)
	udpConnectionsStats      = make(map[int64]int)
	midStreamTCPPackets      int
)

// resetStats resets all package-level capture metrics and tables.
func resetStats() {
	totalBytes = 0
	totalPackets = 0
	hasPacketTime = false
	firstPacketTime = time.Time{}
	lastPacketTime = time.Time{}
	packetLengthStats = make(map[int]int)
	ppsStats = make(map[int64]int)
	ethernetStats = make(map[string]int)
	etherType = make(map[string]int)
	tcpStats = make(map[string]int)
	udpStats = make(map[string]int)
	connectionTable = make(connTable)
	newTCPConnectionsCreated = make(map[int64]int)
	udpConnectionsStats = make(map[int64]int)
	midStreamTCPPackets = 0
}

// captureDuration returns the exact elapsed duration between the first and last packet timestamps.
func captureDuration() time.Duration {
	if !hasPacketTime || !lastPacketTime.After(firstPacketTime) {
		return 0
	}
	return lastPacketTime.Sub(firstPacketTime)
}

// formatPacketSizeBucket formats a histogram bucket threshold for display.
func formatPacketSizeBucket(size int) string {
	if size == 9000 {
		return "> 1518"
	}
	return fmt.Sprintf("≤ %d", size)
}

func main() {
	// Parse flags
	flag.Parse()
	if *pFile == "" {
		fmt.Fprintln(os.Stderr, "error: -r <pcap file> is required")
		flag.Usage()
		os.Exit(2)
	}

	// Open pcap file
	handle, err := pcap.OpenOffline(*pFile)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	// Use the handle as a packet source to process all packets
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		processPacket(packet)
	}

	// If HTML output is requested, generate it and exit
	if *htmlOut != "" {
		if err := generateHTMLReport(*htmlOut); err != nil {
			log.Fatal(err)
		}
		return
	}

	// Initialize and run the UI
	p := tea.NewProgram(initialModel())
	if _, err := p.Run(); err != nil {
		log.Fatal(err)
	}
}
