package main

import (
	"net"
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

	pkt2 := buildPacket(t, base.Add(500*time.Millisecond), 100, eth, ip, udp, gopacket.Payload([]byte("hi")))
	processPacket(pkt2)
	if got := captureDuration(); got != 500*time.Millisecond {
		t.Fatalf("expected 500ms duration, got %v", got)
	}
	if totalPackets != 2 || totalBytes != 200 {
		t.Fatalf("unexpected totals: packets=%d bytes=%d", totalPackets, totalBytes)
	}
}

func TestCanonicalKeyIPv4VsIPv6AndBidirectional(t *testing.T) {
	resetStats()
	base := time.Unix(1700000001, 0)

	// IPv4 0.0.0.1 <-> 0.0.0.2 should NOT collide with IPv6 ::1 <-> ::2.
	k4 := makeConnKey(net.ParseIP("0.0.0.1"), net.ParseIP("0.0.0.2"), 1000, 80, ipProtoTCP)
	k6 := makeConnKey(net.ParseIP("::1"), net.ParseIP("::2"), 1000, 80, ipProtoTCP)
	if k4 == k6 {
		t.Fatalf("IPv4 0.0.0.1/0.0.0.2 collided with IPv6 ::1/::2")
	}

	// Bidirectional TCP flow preserves initiator (client->server).
	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ipC2S := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 168, 1, 10), DstIP: net.IPv4(93, 184, 216, 34)}
	tcpSyn := &layers.TCP{SrcPort: 54321, DstPort: 443, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ipC2S)
	processPacket(buildPacket(t, base, 60, eth, ipC2S, tcpSyn))

	ipS2C := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(93, 184, 216, 34), DstIP: net.IPv4(192, 168, 1, 10)}
	tcpSynAck := &layers.TCP{SrcPort: 443, DstPort: 54321, SYN: true, ACK: true}
	_ = tcpSynAck.SetNetworkLayerForChecksum(ipS2C)
	processPacket(buildPacket(t, base.Add(10*time.Millisecond), 10000, eth, ipS2C, tcpSynAck))

	if len(connectionTable) != 1 {
		t.Fatalf("expected 1 bidirectional connection, got %d", len(connectionTable))
	}
	conns := sortedConnections()
	if conns[0].srcAddr.String() != "192.168.1.10" || conns[0].srcPort != 54321 {
		t.Fatalf("initiator not preserved: got %s:%d", conns[0].srcAddr, conns[0].srcPort)
	}
	if conns[0].account.packets != 2 || conns[0].account.bytes != 10060 {
		t.Fatalf("unexpected accounting: %+v", conns[0].account)
	}
	if packetLengthStats[9000] != 1 || formatPacketSizeBucket(9000) != "> 1518" {
		t.Fatalf("jumbo bucket check failed: count=%d label=%q", packetLengthStats[9000], formatPacketSizeBucket(9000))
	}
}

func TestIPv6ExtensionHeaderTracked(t *testing.T) {
	resetStats()
	base := time.Unix(1700000002, 0)

	eth := makeEthLayer(layers.EthernetTypeIPv6)
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}

	// Serialize IPv6 + UDP first, then splice an 8-byte IPv6 Hop-by-Hop header.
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
	// Splice an 8-byte IPv6 Hop-by-Hop header right after Ethernet (14) + IPv6 (40) = offset 54.
	// Set IPv6 NextHeader (byte 14+6 = 20) to HopByHop (0), increase IPv6 PayloadLength (bytes 14+4..14+5) by 8.
	withHBH := make([]byte, 0, len(raw)+8)
	withHBH = append(withHBH, raw[:54]...)
	// Hop-by-Hop: NextHeader=17 (UDP), HdrExtLen=0 (8 bytes), PadN(1, 4, 0,0,0,0)
	withHBH = append(withHBH, byte(layers.IPProtocolUDP), 0, 1, 4, 0, 0, 0, 0)
	withHBH = append(withHBH, raw[54:]...)
	withHBH[20] = byte(layers.IPProtocolIPv6HopByHop)
	payloadLen := int(withHBH[18])<<8 | int(withHBH[19]) + 8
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

func TestOptionAMidStreamTCPAndReuse(t *testing.T) {
	resetStats()
	base := time.Unix(1700000004, 0)

	eth := makeEthLayer(layers.EthernetTypeIPv4)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, 5), DstIP: net.IPv4(10, 0, 0, 6)}

	// Mid-stream ACK (no SYN seen)
	tcpMid := &layers.TCP{SrcPort: 1111, DstPort: 80, ACK: true, PSH: true}
	_ = tcpMid.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base, 80, eth, ip, tcpMid))

	if len(connectionTable) != 0 {
		t.Fatalf("expected mid-stream TCP packet not to create connection, got %d", len(connectionTable))
	}
	if midStreamTCPPackets != 1 {
		t.Fatalf("expected midStreamTCPPackets=1, got %d", midStreamTCPPackets)
	}

	// Normal SYN -> ACK -> FIN -> reused SYN on another port pair
	tcpSyn := &layers.TCP{SrcPort: 2222, DstPort: 80, SYN: true}
	_ = tcpSyn.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base, 60, eth, ip, tcpSyn))

	tcpAck := &layers.TCP{SrcPort: 2222, DstPort: 80, ACK: true}
	_ = tcpAck.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base.Add(time.Millisecond), 60, eth, ip, tcpAck))

	tcpFin := &layers.TCP{SrcPort: 2222, DstPort: 80, FIN: true, ACK: true}
	_ = tcpFin.SetNetworkLayerForChecksum(ip)
	processPacket(buildPacket(t, base.Add(2*time.Millisecond), 60, eth, ip, tcpFin))

	// Reused 5-tuple SYN
	processPacket(buildPacket(t, base.Add(3*time.Millisecond), 60, eth, ip, tcpSyn))

	if got := newTCPConnectionsCreated[base.Unix()]; got != 2 {
		t.Fatalf("expected 2 TCP connections created on 5-tuple reuse, got %d", got)
	}
}
