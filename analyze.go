package main

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	ipProtoTCP uint8 = 6
	ipProtoUDP uint8 = 17
)

// processPacket decodes each defined layer and collects packet, protocol, and connection statistics.
func processPacket(packet gopacket.Packet) {
	if packet == nil || packet.Metadata() == nil {
		return
	}

	// Get the packet length and count it. Must use Metadata and not
	// the data length to support when full packet was not captured.
	packetLength := int64(packet.Metadata().Length)
	totalBytes += packetLength
	totalPackets++

	ts := packet.Metadata().Timestamp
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

		conn, key, _ := connectionLookup(srcIP, dstIP, srcPort, dstPort, ipProtoTCP)
		if conn != nil {
			if s == StateSynSent && (conn.connState == StateClosing || conn.connState == StateReset) {
				// Reused 5-tuple after termination counts as a new connection.
				newTCPConnectionsCreated[packetSec]++
				conn.srcAddr = cloneIP(srcIP)
				conn.dstAddr = cloneIP(dstIP)
				conn.srcPort = srcPort
				conn.dstPort = dstPort
			}
			conn.connState = s
			conn.account.bytes += packetLength
			conn.account.packets++
		} else if s == StateSynSent {
			connectionTable[key] = &connection{
				srcAddr:   cloneIP(srcIP),
				dstAddr:   cloneIP(dstIP),
				srcPort:   srcPort,
				dstPort:   dstPort,
				protocol:  ipProtoTCP,
				connState: s,
				account:   accounting{bytes: packetLength, packets: 1},
			}
			newTCPConnectionsCreated[packetSec]++
		} else {
			// Option A: mid-stream TCP packets (no initial SYN seen) are not added to connectionTable.
			midStreamTCPPackets++
		}

	case *layers.UDP:
		udpStats["count"]++
		srcPort := uint16(tl.SrcPort)
		dstPort := uint16(tl.DstPort)

		conn, key, _ := connectionLookup(srcIP, dstIP, srcPort, dstPort, ipProtoUDP)
		if conn != nil {
			conn.account.bytes += packetLength
			conn.account.packets++
		} else {
			connectionTable[key] = &connection{
				srcAddr:   cloneIP(srcIP),
				dstAddr:   cloneIP(dstIP),
				srcPort:   srcPort,
				dstPort:   dstPort,
				protocol:  ipProtoUDP,
				connState: StateEstablished,
				account:   accounting{bytes: packetLength, packets: 1},
			}
			udpConnectionsStats[packetSec]++
		}
	}
}
