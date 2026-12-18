package main

import (
	"bytes"
	"net"
	"sort"
	"strconv"
)

// connKey uniquely identifies a bidirectional 5-tuple without hash collisions.
// Endpoints are canonicalized so both Client->Server and Server->Client packets
// map to the same key.
type connKey struct {
	ipA, ipB     [16]byte
	portA, portB uint16
	proto        uint8
}

// connTable maps canonical 5-tuple keys to connection records.
type connTable map[connKey]*connection

// connection represents a network connection with its source and destination information,
// protocol details, connection state, and traffic accounting.
type connection struct {
	srcAddr   net.IP     // Source IP address (initiator)
	dstAddr   net.IP     // Destination IP address (responder)
	srcPort   uint16     // Source port number
	dstPort   uint16     // Destination port number
	protocol  uint8      // IP protocol number (e.g., TCP=6, UDP=17)
	connState TCPState   // Current connection state
	account   accounting // Traffic accounting information
}

// accounting holds traffic statistics for a connection.
type accounting struct {
	bytes   int64 // Total number of bytes transferred
	packets int   // Total number of packets transferred
}

// tcpState represents the TCP flags present in a packet.
type tcpState struct {
	SYN bool // Synchronize sequence numbers
	ACK bool // Acknowledgment field significant
	PSH bool // Push function
	FIN bool // No more data from sender
	RST bool // Reset the connection
}

// ConnectionDirection represents the direction of a network connection.
type ConnectionDirection uint8

const (
	NoDirection    ConnectionDirection = iota // No connection direction determined
	ClientToServer                            // Connection from client to server
	ServerToClient                            // Connection from server to client
)

// TCPState represents the possible states of a TCP connection.
type TCPState uint8

const (
	StateUnknown     TCPState = iota // Initial or unknown state
	StateSynSent                     // SYN packet sent, waiting for SYN-ACK
	StateSynReceived                 // SYN-ACK received, waiting for ACK
	StateEstablished                 // Connection is established and active
	StateClosing                     // FIN seen, connection closing
	StateReset                       // Connection was reset
)

// normalizeIP converts an IPv4 or IPv6 address to a 16-byte representation.
// IPv4 addresses are normalized via To16() (::ffff:a.b.c.d) so they never
// collide with native IPv6 addresses such as ::a.b.c.d.
func normalizeIP(ip net.IP) [16]byte {
	var out [16]byte
	if ip16 := ip.To16(); ip16 != nil {
		copy(out[:], ip16)
	}
	return out
}

// cloneIP returns a copy of ip so stored connections do not alias gopacket backing buffers.
func cloneIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		dup := make(net.IP, len(ip4))
		copy(dup, ip4)
		return dup
	}
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

// makeConnKey builds a canonical, direction-independent key for a 5-tuple.
func makeConnKey(srcIP, dstIP net.IP, srcPort, dstPort uint16, proto uint8) connKey {
	ip1 := normalizeIP(srcIP)
	ip2 := normalizeIP(dstIP)

	cmp := bytes.Compare(ip1[:], ip2[:])
	if cmp > 0 || (cmp == 0 && srcPort > dstPort) {
		ip1, ip2 = ip2, ip1
		srcPort, dstPort = dstPort, srcPort
	}

	return connKey{
		ipA:   ip1,
		ipB:   ip2,
		portA: srcPort,
		portB: dstPort,
		proto: proto,
	}
}

// connectionLookup searches the connection table for an existing connection
// matching the 5-tuple in either direction.
func connectionLookup(srcIP, dstIP net.IP, srcPort, dstPort uint16, ipProto uint8) (*connection, connKey, ConnectionDirection) {
	key := makeConnKey(srcIP, dstIP, srcPort, dstPort, ipProto)
	conn, ok := connectionTable[key]
	if !ok || conn == nil {
		return nil, key, NoDirection
	}

	if conn.srcAddr.Equal(srcIP) && conn.srcPort == srcPort {
		return conn, key, ClientToServer
	}
	return conn, key, ServerToClient
}

// checkTCPState determines the simplified TCP connection state from packet flags.
func checkTCPState(t tcpState) TCPState {
	if t.RST {
		return StateReset
	}
	if t.SYN && !t.ACK {
		return StateSynSent
	}
	if t.SYN && t.ACK {
		return StateSynReceived
	}
	if t.FIN {
		return StateClosing
	}
	if t.ACK {
		return StateEstablished
	}
	return StateUnknown
}

// formatHostPort formats an IP and port safely for both IPv4 and IPv6.
func formatHostPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// protocolName returns a human-readable protocol name for common IP protocols.
func protocolName(proto uint8) string {
	switch proto {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	default:
		return strconv.Itoa(int(proto))
	}
}

// sortedConnections returns all tracked connections in a deterministic order
// (bytes descending, packets descending, then endpoint/protocol tie-breakers).
func sortedConnections() []*connection {
	conns := make([]*connection, 0, len(connectionTable))
	for _, conn := range connectionTable {
		if conn != nil {
			conns = append(conns, conn)
		}
	}
	sort.Slice(conns, func(i, j int) bool {
		a, b := conns[i], conns[j]
		if a.account.bytes != b.account.bytes {
			return a.account.bytes > b.account.bytes
		}
		if a.account.packets != b.account.packets {
			return a.account.packets > b.account.packets
		}
		aSrc, bSrc := a.srcAddr.String(), b.srcAddr.String()
		if aSrc != bSrc {
			return aSrc < bSrc
		}
		if a.srcPort != b.srcPort {
			return a.srcPort < b.srcPort
		}
		aDst, bDst := a.dstAddr.String(), b.dstAddr.String()
		if aDst != bDst {
			return aDst < bDst
		}
		if a.dstPort != b.dstPort {
			return a.dstPort < b.dstPort
		}
		return a.protocol < b.protocol
	})
	return conns
}
