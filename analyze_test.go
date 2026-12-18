package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func buildPacket(t *testing.T, ts time.Time, wireLen int, layerStack ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}
	if err := gopacket.SerializeLayers(buf, opts, layerStack...); err != nil {
		t.Fatalf("SerializeLayers failed: %v", err)
	}
	raw := buf.Bytes()
	if wireLen < len(raw) {
		wireLen = len(raw)
	}
	pkt := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
	pkt.Metadata().Timestamp = ts
	pkt.Metadata().CaptureLength = len(raw)
	pkt.Metadata().Length = wireLen
	return pkt
}

func makeEthLayer(ethType layers.EthernetType) *layers.Ethernet {
	return &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: ethType,
	}
}

func TestProcessPacketEmptyAndNil(t *testing.T) {
	resetStats()
	processPacket(nil)
	if totalPackets != 0 || captureDuration() != 0 {
		t.Fatalf("expected 0 packets and 0 duration, got %d packets, %v duration", totalPackets, captureDuration())
	}
}

func TestProcessPacketSingleAndSubSecondDuration(t *testing.T) {
	resetStats()
	base := time.Unix(1700000000, 100_000_000)

	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    net.IPv4(10, 0, 0, 1),
		DstIP:    net.IPv4(10, 0, 0, 2),
	}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}

	pkt1 := buildPacket(t, base, 100, eth, ip, udp, gopacket.Payload([]byte("hi")))
	processPacket(pkt1)
	if captureDuration() != 0 {
		t.Fatalf("single packet duration should be 0, got %v", captureDuration())
	}
	if truncatedPackets != 1 {
		t.Fatalf("expected truncatedPackets=1 when CaptureLength < wireLen, got %d", truncatedPackets)
	}

	pkt2 := buildPacket(t, base.Add(500*time.Millisecond), 100, eth, ip, udp, gopacket.Payload([]byte("hi")))
	processPacket(pkt2)
	if got := captureDuration(); got != 500*time.Millisecond {
		t.Fatalf("expected 500ms duration, got %v", got)
	}
	if totalPackets != 2 || totalBytes != 200 || bpsStats[base.Unix()] != 200 {
		t.Fatalf("unexpected totals: packets=%d bytes=%d bps=%d", totalPackets, totalBytes, bpsStats[base.Unix()])
	}
}

func TestCanonicalKeyIPv4VsIPv6AndDirectionalAccounting(t *testing.T) {
	resetStats()
	base := time.Unix(1700000001, 0)

	k4 := makeConnKey(net.ParseIP("0.0.0.1"), net.ParseIP("0.0.0.2"), 1000, 80, ipProtoTCP)
	k6 := makeConnKey(net.ParseIP("::1"), net.ParseIP("::2"), 1000, 80, ipProtoTCP)
	if k4 == k6 {
		t.Fatalf("IPv4 0.0.0.1/0.0.0.2 collided with IPv6 ::1/::2")
	}

	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ipC2S := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 168, 1, 10), DstIP: net.IPv4(93, 184, 216, 34)}
	tcpSyn := &layers.TCP{SrcPort: 54321, DstPort: 443, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ipC2S)
	processPacket(buildPacket(t, base, 60, eth, ipC2S, tcpSyn))

	ipS2C := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(93, 184, 216, 34), DstIP: net.IPv4(192, 168, 1, 10)}
	tcpSynAck := &layers.TCP{SrcPort: 443, DstPort: 54321, SYN: true, ACK: true}
	_ = tcpSynAck.SetNetworkLayerForChecksum(ipS2C)
	processPacket(buildPacket(t, base.Add(150*time.Millisecond), 10000, eth, ipS2C, tcpSynAck))

	if len(connectionTable) != 1 {
		t.Fatalf("expected 1 bidirectional connection, got %d", len(connectionTable))
	}
	conns := sortedConnections()
	c := conns[0]
	if c.srcAddr.String() != "192.168.1.10" || c.srcPort != 54321 {
		t.Fatalf("initiator not preserved: got %s:%d", c.srcAddr, c.srcPort)
	}
	if c.account.c2sBytes != 60 || c.account.s2cBytes != 10000 || c.account.c2sPackets != 1 || c.account.s2cPackets != 1 {
		t.Fatalf("unexpected directional accounting: %+v", c.account)
	}
	if c.duration() != 150*time.Millisecond {
		t.Fatalf("expected flow duration 150ms, got %v", c.duration())
	}
	if c.isAsymmetric() || c.isUnansweredSYN() {
		t.Fatalf("bidirectional flow should not be asymmetric or unanswered")
	}
	if ws := c.wiresharkFilter(); ws != "ip.addr == 192.168.1.10 && ip.addr == 93.184.216.34 && tcp.port == 54321 && tcp.port == 443" {
		t.Fatalf("unexpected wireshark filter: %q", ws)
	}
	if packetLengthStats[9000] != 1 || formatPacketSizeBucket(9000) != "> 1518" {
		t.Fatalf("jumbo bucket check failed: count=%d label=%q", packetLengthStats[9000], formatPacketSizeBucket(9000))
	}
}

func TestIPv6ExtensionHeaderAndWiresharkFilter(t *testing.T) {
	resetStats()
	base := time.Unix(1700000002, 0)

	eth := makeEthLayer(layers.EthernetTypeIPv6)
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	ip6Udp := &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		NextHeader: layers.IPProtocolUDP,
		SrcIP:      net.ParseIP("fe80::1"),
		DstIP:      net.ParseIP("ff02::fb"),
	}
	_ = udp.SetNetworkLayerForChecksum(ip6Udp)
	if err := gopacket.SerializeLayers(buf, opts, eth, ip6Udp, udp, gopacket.Payload([]byte("mdns"))); err != nil {
		t.Fatalf("serialize failed: %v", err)
	}
	raw := buf.Bytes()
	withHBH := make([]byte, 0, len(raw)+8)
	withHBH = append(withHBH, raw[:54]...)
	withHBH = append(withHBH, byte(layers.IPProtocolUDP), 0, 1, 4, 0, 0, 0, 0)
	withHBH = append(withHBH, raw[54:]...)
	withHBH[20] = byte(layers.IPProtocolIPv6HopByHop)
	payloadLen := (int(withHBH[18])<<8 | int(withHBH[19])) + 8
	withHBH[18] = byte(payloadLen >> 8)
	withHBH[19] = byte(payloadLen)

	pkt := gopacket.NewPacket(withHBH, layers.LayerTypeEthernet, gopacket.Default)
	pkt.Metadata().Timestamp = base
	pkt.Metadata().CaptureLength = len(withHBH)
	pkt.Metadata().Length = len(withHBH)

	processPacket(pkt)
	if udpStats["count"] != 1 || len(connectionTable) != 1 {
		t.Fatalf("expected IPv6+HBH+UDP to be tracked; udpStats=%d conns=%d", udpStats["count"], len(connectionTable))
	}
	c := sortedConnections()[0]
	if !c.isIPv6() || !c.isAsymmetric() {
		t.Fatalf("expected IPv6 asymmetric flow")
	}
	// Equal srcPort & dstPort should deduplicate udp.port clause.
	if ws := c.wiresharkFilter(); ws != "ipv6.addr == fe80::1 && ipv6.addr == ff02::fb && udp.port == 5353" {
		t.Fatalf("unexpected IPv6 wireshark filter: %q", ws)
	}
}

func TestFragmentedIPv4DoesNotCreateZeroPortConn(t *testing.T) {
	resetStats()
	base := time.Unix(1700000003, 0)

	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ipFrag := &layers.IPv4{
		Version:    4,
		IHL:        5,
		TTL:        64,
		FragOffset: 100,
		Protocol:   layers.IPProtocolUDP,
		SrcIP:      net.IPv4(10, 1, 1, 1),
		DstIP:      net.IPv4(10, 1, 1, 2),
	}
	pkt := buildPacket(t, base, 60, eth, ipFrag, gopacket.Payload([]byte("fragment payload")))
	processPacket(pkt)

	if len(connectionTable) != 0 {
		t.Fatalf("expected 0 connections for non-initial IP fragment, got %d", len(connectionTable))
	}
}

func TestOptionAMidStreamTCPAndAnomalies(t *testing.T) {
	resetStats()
	base := time.Unix(1700000004, 0)

	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, 5), DstIP: net.IPv4(10, 0, 0, 6)}

	// Mid-stream ACK (no SYN seen)
	tcpMid := &layers.TCP{SrcPort: 1111, DstPort: 80, ACK: true, PSH: true}
	_ = tcpMid.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base, 80, eth, ip, tcpMid))
	if len(connectionTable) != 0 || midStreamTCPPackets != 1 {
		t.Fatalf("expected mid-stream packet excluded and counted")
	}

	// Unanswered SYN flow + RST flow
	tcpSyn := &layers.TCP{SrcPort: 2222, DstPort: 80, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base, 60, eth, ip, tcpSyn))

	tcpSyn2 := &layers.TCP{SrcPort: 3333, DstPort: 443, SYN: true}
	_ = tcpSyn2.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base, 60, eth, ip, tcpSyn2))
	tcpRst := &layers.TCP{SrcPort: 3333, DstPort: 443, RST: true, ACK: true}
	_ = tcpRst.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base.Add(2*time.Millisecond), 60, eth, ip, tcpRst))

	anom := computeAnomalies()
	if anom.UnansweredSYNs != 2 || anom.ResetFlows != 1 || anom.MidStreamTCPPackets != 1 {
		t.Fatalf("unexpected anomaly summary: %+v", anom)
	}
	if tcpFlagCounts["SYN"] != 2 || tcpFlagCounts["RST"] != 1 {
		t.Fatalf("unexpected tcpFlagCounts: %+v", tcpFlagCounts)
	}
}

func TestL2L4VLANARPICMPAndSparkline(t *testing.T) {
	resetStats()
	base := time.Unix(1700000005, 0)

	// 802.1Q VLAN + ARP Request
	ethDot1Q := makeEthLayer(layers.EthernetTypeDot1Q)
	vlan := &layers.Dot1Q{VLANIdentifier: 100, Type: layers.EthernetTypeARP}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte{0, 1, 2, 3, 4, 5},
		SourceProtAddress: []byte{10, 0, 0, 1},
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    []byte{10, 0, 0, 2},
	}
	processPacket(buildPacket(t, base, 60, ethDot1Q, vlan, arp))

	// ICMPv4 Destination Unreachable
	ethIP := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(10, 0, 0, 1)}
	icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeDestinationUnreachable, 3)}
	processPacket(buildPacket(t, base.Add(2*time.Second), 70, ethIP, ip, icmp, gopacket.Payload(make([]byte, 28))))

	if vlanStats[100] != 1 {
		t.Fatalf("expected VLAN 100 count=1, got %d", vlanStats[100])
	}
	if arpStats["Request"] != 1 {
		t.Fatalf("expected ARP Request=1, got %d", arpStats["Request"])
	}
	if icmpErrorPackets != 1 || len(icmpStats) != 1 {
		t.Fatalf("expected icmpErrorPackets=1, got %d (stats=%+v)", icmpErrorPackets, icmpStats)
	}

	spark := renderSparkline(ppsStats, 10)
	if len([]rune(spark)) != 3 || !strings.ContainsRune(spark, '▁') || !strings.ContainsRune(spark, '█') {
		t.Fatalf("expected 3-char sparkline showing gap second, got %q", spark)
	}
}

func TestCIDRMatchingAndFormatters(t *testing.T) {
	if !ipMatchesFilter(net.ParseIP("192.168.68.79"), "192.168.68.0/24") {
		t.Fatal("expected IPv4 CIDR match")
	}
	if ipMatchesFilter(net.ParseIP("10.0.0.1"), "192.168.68.0/24") {
		t.Fatal("did not expect IPv4 CIDR match")
	}
	if !ipMatchesFilter(net.ParseIP("fe80::e6f0:42ff:fe3a:1126"), "fe80::/10") {
		t.Fatal("expected IPv6 CIDR match")
	}
	if !ipMatchesFilter(net.ParseIP("fe80::1"), "[fe80::1]") {
		t.Fatal("expected bracketed IPv6 substring match")
	}
	if formatService(ipProtoTCP, 443) != "443/TCP (HTTPS)" {
		t.Fatalf("unexpected service format: %q", formatService(ipProtoTCP, 443))
	}
	if formatBytes(1_500_000) != "1.50 MB" {
		t.Fatalf("unexpected formatBytes: %q", formatBytes(1_500_000))
	}
}
