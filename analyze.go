package main

import (
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	ipProtoTCP uint8 = 6
	ipProtoUDP uint8 = 17
)

// processPacket decodes each defined layer and collects packet, protocol, L2-L4 diagnostics,
// and directional connection statistics.
func processPacket(packet gopacket.Packet) {
	if packet == nil || packet.Metadata() == nil {
		return
	}

	meta := packet.Metadata()
	packetLength := int64(meta.Length)
	totalBytes += packetLength
	totalPackets++
	if meta.CaptureLength > 0 && meta.CaptureLength < meta.Length {
		truncatedPackets++
	}

	ts := meta.Timestamp
	if !ts.IsZero() {
		if !hasPacketTime {
			firstPacketTime = ts
			lastPacketTime = ts
			hasPacketTime = true
		} else {
			if ts.Before(firstPacketTime) {
				firstPacketTime = ts
			}
			if ts.After(lastPacketTime) {
				lastPacketTime = ts
			}
		}
	}
	packetSec := ts.Unix()
	ppsStats[packetSec]++
	bpsStats[packetSec] += packetLength

	switch {
	case packetLength <= 66:
		packetLengthStats[66]++
	case packetLength <= 128:
		packetLengthStats[128]++
	case packetLength <= 256:
		packetLengthStats[256]++
	case packetLength <= 384:
		packetLengthStats[384]++
	case packetLength <= 512:
		packetLengthStats[512]++
	case packetLength <= 768:
		packetLengthStats[768]++
	case packetLength <= 1024:
		packetLengthStats[1024]++
	case packetLength <= 1518:
		packetLengthStats[1518]++
	default:
		packetLengthStats[9000]++
	}

	// Get the Ethernet stats
	ethernetLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethernetPacket, ok := ethernetLayer.(*layers.Ethernet); ok && ethernetPacket != nil {
		etherType[ethernetPacket.EthernetType.String()]++
		ethernetStats["count"]++
	} else {
		ethernetStats["countErr"]++
	}

	// Collect 802.1Q VLAN tags across all layers (supports Q-in-Q)
	for _, layer := range packet.Layers() {
		if dot1q, ok := layer.(*layers.Dot1Q); ok && dot1q != nil {
			vlanStats[dot1q.VLANIdentifier]++
		}
	}

	// Collect ARP stats
	if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
		if arp, ok := arpLayer.(*layers.ARP); ok && arp != nil {
			switch arp.Operation {
			case layers.ARPRequest:
				arpStats["Request"]++
			case layers.ARPReply:
				arpStats["Reply"]++
			default:
				arpStats["Other"]++
			}
		}
	}

	// Collect ICMPv4 / ICMPv6 stats
	if icmp4Layer := packet.Layer(layers.LayerTypeICMPv4); icmp4Layer != nil {
		if icmp4, ok := icmp4Layer.(*layers.ICMPv4); ok && icmp4 != nil {
			icmpStats["ICMPv4 "+icmp4.TypeCode.String()]++
			switch icmp4.TypeCode.Type() {
			case layers.ICMPv4TypeDestinationUnreachable,
				layers.ICMPv4TypeTimeExceeded,
				layers.ICMPv4TypeParameterProblem,
				layers.ICMPv4TypeSourceQuench:
				icmpErrorPackets++
			}
		}
	}
	if icmp6Layer := packet.Layer(layers.LayerTypeICMPv6); icmp6Layer != nil {
		if icmp6, ok := icmp6Layer.(*layers.ICMPv6); ok && icmp6 != nil {
			icmpStats["ICMPv6 "+icmp6.TypeCode.String()]++
			switch icmp6.TypeCode.Type() {
			case layers.ICMPv6TypeDestinationUnreachable,
				layers.ICMPv6TypePacketTooBig,
				layers.ICMPv6TypeTimeExceeded,
				layers.ICMPv6TypeParameterProblem:
				icmpErrorPackets++
			}
		}
	}

	// Extract network-layer endpoints using NetworkLayer() to avoid mixing outer/inner layers.
	var srcIP, dstIP net.IP
	switch nl := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		srcIP = nl.SrcIP
		dstIP = nl.DstIP
	case *layers.IPv6:
		srcIP = nl.SrcIP
		dstIP = nl.DstIP
	default:
		return
	}

	if srcIP == nil || dstIP == nil {
		return
	}

	// Extract transport-layer protocol from TransportLayer() so IPv6 extension headers
	// are handled properly and fragmented/truncated packets without a transport header
	// do not synthesize bogus :0 connections.
	switch tl := packet.TransportLayer().(type) {
	case *layers.TCP:
		tcpStats["count"]++
		srcPort := uint16(tl.SrcPort)
		dstPort := uint16(tl.DstPort)
		state := tcpState{tl.SYN, tl.ACK, tl.PSH, tl.FIN, tl.RST}
		s := checkTCPState(state)

		if tl.SYN && !tl.ACK {
			tcpFlagCounts["SYN"]++
		}
		if tl.SYN && tl.ACK {
			tcpFlagCounts["SYN-ACK"]++
		}
		if tl.ACK {
			tcpFlagCounts["ACK"]++
		}
		if tl.PSH {
			tcpFlagCounts["PSH"]++
		}
		if tl.FIN {
			tcpFlagCounts["FIN"]++
		}
		if tl.RST {
			tcpFlagCounts["RST"]++
		}

		var mask TCPFlagMask
		if tl.SYN && !tl.ACK {
			mask |= FlagSYN
		}
		if tl.SYN && tl.ACK {
			mask |= FlagSYNACK
		}
		if tl.ACK {
			mask |= FlagACK
		}
		if tl.PSH {
			mask |= FlagPSH
		}
		if tl.FIN {
			mask |= FlagFIN
		}
		if tl.RST {
			mask |= FlagRST
		}

		conn, key, dir := connectionLookup(srcIP, dstIP, srcPort, dstPort, ipProtoTCP)
		if conn != nil {
			if s == StateSynSent && (conn.connState == StateClosing || conn.connState == StateReset) {
				// Reused 5-tuple after termination counts as a new connection.
				newTCPConnectionsCreated[packetSec]++
				conn.srcAddr = cloneIP(srcIP)
				conn.dstAddr = cloneIP(dstIP)
				conn.srcPort = srcPort
				conn.dstPort = dstPort
				dir = ClientToServer
			}
			conn.connState = s
			conn.flagsSeen |= mask
			updateConnTimestamps(conn, ts)
			addDirectionalAccounting(&conn.account, dir, packetLength)
		} else if s == StateSynSent {
			c := &connection{
				srcAddr:   cloneIP(srcIP),
				dstAddr:   cloneIP(dstIP),
				srcPort:   srcPort,
				dstPort:   dstPort,
				protocol:  ipProtoTCP,
				connState: s,
				flagsSeen: mask,
				firstSeen: ts,
				lastSeen:  ts,
			}
			addDirectionalAccounting(&c.account, ClientToServer, packetLength)
			connectionTable[key] = c
			newTCPConnectionsCreated[packetSec]++
		} else {
			// Option A: mid-stream TCP packets (no initial SYN seen) are not added to connectionTable.
			midStreamTCPPackets++
		}

	case *layers.UDP:
		udpStats["count"]++
		srcPort := uint16(tl.SrcPort)
		dstPort := uint16(tl.DstPort)

		conn, key, dir := connectionLookup(srcIP, dstIP, srcPort, dstPort, ipProtoUDP)
		if conn != nil {
			updateConnTimestamps(conn, ts)
			addDirectionalAccounting(&conn.account, dir, packetLength)
		} else {
			c := &connection{
				srcAddr:   cloneIP(srcIP),
				dstAddr:   cloneIP(dstIP),
				srcPort:   srcPort,
				dstPort:   dstPort,
				protocol:  ipProtoUDP,
				connState: StateEstablished,
				firstSeen: ts,
				lastSeen:  ts,
			}
			addDirectionalAccounting(&c.account, ClientToServer, packetLength)
			connectionTable[key] = c
			udpConnectionsStats[packetSec]++
		}
	}
}

func updateConnTimestamps(conn *connection, ts time.Time) {
	if ts.IsZero() {
		return
	}
	if conn.firstSeen.IsZero() || ts.Before(conn.firstSeen) {
		conn.firstSeen = ts
	}
	if conn.lastSeen.IsZero() || ts.After(conn.lastSeen) {
		conn.lastSeen = ts
	}
}

func addDirectionalAccounting(acc *accounting, dir ConnectionDirection, packetLength int64) {
	acc.bytes += packetLength
	acc.packets++
	if dir == ServerToClient {
		acc.s2cBytes += packetLength
		acc.s2cPackets++
	} else {
		acc.c2sBytes += packetLength
		acc.c2sPackets++
	}
}

// anomalySummary captures key network fault signals across the capture.
type anomalySummary struct {
	ResetFlows         int
	UnansweredSYNs     int
	AsymmetricFlows    int
	MidStreamTCPPackets int
	TruncatedPackets   int
	NonEthernetPackets int
	ICMPErrors         int
}

func computeAnomalies() anomalySummary {
	summary := anomalySummary{
		MidStreamTCPPackets: midStreamTCPPackets,
		TruncatedPackets:   truncatedPackets,
		NonEthernetPackets: ethernetStats["countErr"],
		ICMPErrors:         icmpErrorPackets,
	}
	for _, conn := range connectionTable {
		if conn == nil {
			continue
		}
		if conn.isReset() {
			summary.ResetFlows++
		}
		if conn.isUnansweredSYN() {
			summary.UnansweredSYNs++
		}
		if conn.isAsymmetric() {
			summary.AsymmetricFlows++
		}
	}
	return summary
}

// talkerMetric chooses how Top Talkers and Top Services are ranked.
type talkerMetric int

const (
	metricBytes talkerMetric = iota
	metricPackets
	metricFlows
)

func (m talkerMetric) String() string {
	switch m {
	case metricBytes:
		return "Bytes"
	case metricPackets:
		return "Packets"
	case metricFlows:
		return "Flows"
	default:
		return "Bytes"
	}
}

// talkerStat aggregates traffic volume for a source IP, destination IP, or destination service.
type talkerStat struct {
	Key     string
	Bytes   int64
	Packets int
	Flows   int
}

// topTalkers aggregates tracked flows by "src", "dst", or "service" and returns the top limit entries.
func topTalkers(kind string, metric talkerMetric, limit int) []talkerStat {
	agg := make(map[string]*talkerStat)
	for _, conn := range connectionTable {
		if conn == nil {
			continue
		}
		var key string
		switch kind {
		case "src":
			key = conn.srcAddr.String()
		case "dst":
			key = conn.dstAddr.String()
		case "service":
			key = formatService(conn.protocol, conn.dstPort)
		default:
			continue
		}
		entry, ok := agg[key]
		if !ok {
			entry = &talkerStat{Key: key}
			agg[key] = entry
		}
		entry.Bytes += conn.account.bytes
		entry.Packets += conn.account.packets
		entry.Flows++
	}

	list := make([]talkerStat, 0, len(agg))
	for _, v := range agg {
		list = append(list, *v)
	}

	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		switch metric {
		case metricPackets:
			if a.Packets != b.Packets {
				return a.Packets > b.Packets
			}
		case metricFlows:
			if a.Flows != b.Flows {
				return a.Flows > b.Flows
			}
		default:
			if a.Bytes != b.Bytes {
				return a.Bytes > b.Bytes
			}
		}
		if a.Bytes != b.Bytes {
			return a.Bytes > b.Bytes
		}
		if a.Packets != b.Packets {
			return a.Packets > b.Packets
		}
		if a.Flows != b.Flows {
			return a.Flows > b.Flows
		}
		return a.Key < b.Key
	})

	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list
}

func peakPerSecondInt(m map[int64]int) (int, int64) {
	peak := 0
	var peakSec int64
	for sec, count := range m {
		if count > peak || (count == peak && (peakSec == 0 || sec < peakSec)) {
			peak = count
			peakSec = sec
		}
	}
	return peak, peakSec
}

func peakThroughputMbps(m map[int64]int64) (float64, int64) {
	var peakBytes int64
	var peakSec int64
	for sec, b := range m {
		if b > peakBytes || (b == peakBytes && (peakSec == 0 || sec < peakSec)) {
			peakBytes = b
			peakSec = sec
		}
	}
	return float64(peakBytes) * 8 / 1_000_000, peakSec
}

var sparkBlocks = []rune("▁▂▃▄▅▆▇█")

func renderSparkline(m map[int64]int, width int) string {
	converted := make(map[int64]int64, len(m))
	for k, v := range m {
		converted[k] = int64(v)
	}
	return renderSparklineInt64(converted, width)
}

func renderSparklineInt64(m map[int64]int64, width int) string {
	if len(m) == 0 || width <= 0 {
		return "(no data)"
	}

	var minSec, maxSec int64
	first := true
	for sec := range m {
		if first || sec < minSec {
			minSec = sec
		}
		if first || sec > maxSec {
			maxSec = sec
		}
		first = false
	}

	span := int(maxSec-minSec) + 1
	if span <= 0 {
		span = 1
	}

	// Build contiguous per-second timeline so zero-activity gaps are visible.
	// Guard huge sparse spans (e.g., synthetic tests with years apart) by capping direct expansion.
	var series []int64
	if span <= 4096 {
		series = make([]int64, span)
		for sec, val := range m {
			series[sec-minSec] = val
		}
	} else {
		secs := make([]int64, 0, len(m))
		for sec := range m {
			secs = append(secs, sec)
		}
		sort.Slice(secs, func(i, j int) bool { return secs[i] < secs[j] })
		series = make([]int64, len(secs))
		for i, sec := range secs {
			series[i] = m[sec]
		}
	}

	// Downsample into <= width buckets using bucket max so spikes stay visible.
	if len(series) > width {
		buckets := make([]int64, width)
		for i, val := range series {
			b := (i * width) / len(series)
			if b >= width {
				b = width - 1
			}
			if val > buckets[b] {
				buckets[b] = val
			}
		}
		series = buckets
	}

	var maxVal int64
	for _, v := range series {
		if v > maxVal {
			maxVal = v
		}
	}

	var b strings.Builder
	for _, v := range series {
		if maxVal == 0 || v <= 0 {
			b.WriteRune(sparkBlocks[0])
			continue
		}
		idx := int((v * int64(len(sparkBlocks)-1)) / maxVal)
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sparkBlocks) {
			idx = len(sparkBlocks) - 1
		}
		b.WriteRune(sparkBlocks[idx])
	}
	return b.String()
}

func tcpHandshakeRatio() float64 {
	syn := tcpFlagCounts["SYN"]
	if syn == 0 {
		return 0
	}
	return float64(tcpFlagCounts["SYN-ACK"]) / float64(syn) * 100
}
