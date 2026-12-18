package main

import (
	"fmt"
	"html/template"
	"os"
	"sort"
	"strconv"
	"time"
)

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Packet Analysis Report</title>
    <style>
        :root {
            --primary-color: #00B4D8;
            --background-color:rgb(62, 62, 62);
            --text-color: #FFFFFF;
            --card-background: #2D2D2D;
            --border-color: #3D3D3D;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            background-color: var(--background-color);
            color: var(--text-color);
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
        }

        h1 {
            color: var(--primary-color);
            text-align: center;
            margin-bottom: 2rem;
        }

        .card {
            background-color: var(--card-background);
            border-radius: 8px;
            padding: 1.5rem;
            margin-bottom: 1.5rem;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1);
        }

        .card h2 {
            color: var(--primary-color);
            margin-top: 0;
            margin-bottom: 1rem;
        }

        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1rem;
        }

        .metric {
            background-color: var(--background-color);
            padding: 1rem;
            border-radius: 4px;
            border: 1px solid var(--border-color);
        }

        .metric-label {
            color: #888;
            font-size: 0.9rem;
            margin-bottom: 0.5rem;
        }

        .metric-value {
            font-size: 1.2rem;
            font-weight: bold;
            color: var(--primary-color);
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
        }

        th, td {
            padding: 0.75rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }

        th {
            background-color: var(--card-background);
            color: var(--primary-color);
        }

        tr:hover {
            background-color: var(--card-background);
        }

        .histogram-container {
            margin-top: 10px;
            margin-bottom: 2rem;
            padding: 2rem 0;
            background-color: var(--background-color);
            border-radius: 4px;
        }

        .histogram {
            display: flex;
            align-items: flex-end;
            height: 200px;
            gap: 4px;
            margin-top: 1rem;
            position: relative;
            padding: 0 1rem;
        }

        .bar {
            flex: 1;
            background-color: var(--primary-color);
            min-width: 20px;
            transition: height 0.3s ease;
            position: relative;
        }

        .bar:hover {
            opacity: 0.8;
        }

        .bar-label {
            position: absolute;
            bottom: -20px;
            left: 50%;
            transform: translateX(-50%);
            font-size: 0.8rem;
            color: var(--text-color);
            white-space: nowrap;
        }

        .bar-count {
            position: absolute;
            top: -20px;
            left: 50%;
            transform: translateX(-50%);
            font-size: 0.8rem;
            color: var(--text-color);
            white-space: nowrap;
        }

        .timestamp {
            text-align: center;
            color: #888;
            margin-top: 2rem;
        }

        /* Connection table styles */
        .filter-section {
            margin-bottom: 1rem;
        }

        .filter-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 1rem;
            margin-bottom: 1rem;
        }

        .filter-item {
            display: flex;
            flex-direction: column;
        }

        .filter-item label {
            color: #888;
            font-size: 0.9rem;
            margin-bottom: 0.5rem;
        }

        .filter-item input {
            background-color: var(--background-color);
            border: 1px solid var(--border-color);
            color: var(--text-color);
            padding: 0.5rem;
            border-radius: 4px;
            font-size: 0.9rem;
        }

        .filter-item input:focus {
            outline: none;
            border-color: var(--primary-color);
        }

        .table-container {
            overflow-x: auto;
            margin-top: 1rem;
        }

        #connectionTable {
            width: 100%;
            border-collapse: collapse;
        }

        #connectionTable th {
            position: sticky;
            top: 0;
            background-color: var(--card-background);
            z-index: 1;
        }

        #connectionTable tbody tr:nth-child(even) {
            background-color: var(--background-color);
        }

        #connectionTable tbody tr:hover {
            background-color: var(--card-background);
        }

        /* Pagination styles */
        .pagination {
            display: flex;
            justify-content: center;
            align-items: center;
            gap: 1rem;
            margin-top: 1rem;
            padding: 0.5rem;
        }

        .pagination-btn {
            background-color: var(--primary-color);
            color: var(--text-color);
            border: none;
            padding: 0.5rem 1rem;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.9rem;
            transition: opacity 0.2s;
        }

        .pagination-btn:hover {
            opacity: 0.8;
        }

        .pagination-btn:disabled {
            background-color: var(--border-color);
            cursor: not-allowed;
            opacity: 0.5;
        }

        #pageInfo {
            color: var(--text-color);
            font-size: 0.9rem;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Packet Analysis Report</h1>
        
        <div class="card">
            <h2>Overview</h2>
            <div class="metric-grid">
                <div class="metric">
                    <div class="metric-label">Total Packets</div>
                    <div class="metric-value">{{.TotalPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Total Bytes</div>
                    <div class="metric-value">{{.TotalBytes}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Average Packet Size</div>
                    <div class="metric-value">{{.AvgPacketSize}} bytes</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Capture Duration</div>
                    <div class="metric-value">{{.Duration}}</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Protocol Distribution</h2>
            <div class="metric-grid">
                <div class="metric">
                    <div class="metric-label">Ethernet Packets</div>
                    <div class="metric-value">{{.EthernetPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">TCP Packets</div>
                    <div class="metric-value">{{.TCPPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">UDP Packets</div>
                    <div class="metric-value">{{.UDPPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Non-Ethernet Packets</div>
                    <div class="metric-value">{{.NonEthernetPackets}}</div>
                </div>
            </div>
            <table>
                <tr>
                    <th>Protocol Type</th>
                    <th>Count</th>
                </tr>
                {{range .ProtocolTypes}}
                <tr>
                    <td>{{.Name}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Connection Statistics</h2>
            <div class="metric-grid">
                <div class="metric">
                    <div class="metric-label">Total TCP Connections</div>
                    <div class="metric-value">{{.TotalTCPConns}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Avg TCP Connections/Second</div>
                    <div class="metric-value">{{.AvgTCPConnsPerSec}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Peak TCP Connections/Second</div>
                    <div class="metric-value">{{.PeakTCPConnsPerSec}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Mid-stream TCP Packets (no SYN)</div>
                    <div class="metric-value">{{.MidStreamTCPPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Total UDP Connections</div>
                    <div class="metric-value">{{.TotalUDPConns}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Avg UDP Connections/Second</div>
                    <div class="metric-value">{{.AvgUDPConnsPerSec}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Peak UDP Connections/Second</div>
                    <div class="metric-value">{{.PeakUDPConnsPerSec}}</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Packet Distribution</h2>
            <div class="metric-grid">
                <div class="metric">
                    <div class="metric-label">Total Packets</div>
                    <div class="metric-value">{{.TotalPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Average Packet Size</div>
                    <div class="metric-value">{{.AvgPacketSize}} bytes</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Average Packets/Second</div>
                    <div class="metric-value">{{.AvgPacketsPerSecond}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Average Throughput</div>
                    <div class="metric-value">{{.AvgThroughput}} Mbps</div>
                </div>
            </div>
            <div class="histogram-container">
                <div class="histogram">
                    {{range .PacketSizeBars}}
                    <div class="bar" style="height: {{.Height}}%" title="{{.Label}}: {{.Count}} packets">
                        <div class="bar-count">{{.Count}}</div>
                        <div class="bar-label">{{.Label}}</div>
                    </div>
                    {{end}}
                </div>
            </div>
            <table>
                <tr>
                    <th>Size Range</th>
                    <th>Count</th>
                </tr>
                {{range .PacketSizeStats}}
                <tr>
                    <td>{{.Range}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Top Connections</h2>
            <table>
                <tr>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Protocol</th>
                    <th>Bytes</th>
                    <th>Packets</th>
                </tr>
                {{range .TopConnections}}
                <tr>
                    <td>{{.Source}}</td>
                    <td>{{.Destination}}</td>
                    <td>{{.Protocol}}</td>
                    <td>{{.Bytes}}</td>
                    <td>{{.Packets}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Top Source IPs</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Connections</th>
                </tr>
                {{range .TopSourceIPs}}
                <tr>
                    <td>{{.IP}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Top Destination IPs</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Connections</th>
                </tr>
                {{range .TopDestIPs}}
                <tr>
                    <td>{{.IP}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>All Connections</h2>
            <div class="filter-section">
                <div class="filter-grid">
                    <div class="filter-item">
                        <label>Source IP:</label>
                        <input type="text" id="srcIPFilter" placeholder="Filter by source IP">
                    </div>
                    <div class="filter-item">
                        <label>Source Port:</label>
                        <input type="text" id="srcPortFilter" placeholder="Filter by source port">
                    </div>
                    <div class="filter-item">
                        <label>Destination IP:</label>
                        <input type="text" id="dstIPFilter" placeholder="Filter by destination IP">
                    </div>
                    <div class="filter-item">
                        <label>Destination Port:</label>
                        <input type="text" id="dstPortFilter" placeholder="Filter by destination port">
                    </div>
                    <div class="filter-item">
                        <label>Protocol:</label>
                        <input type="text" id="protoFilter" placeholder="Filter by protocol (TCP, UDP, 6, 17)">
                    </div>
                </div>
            </div>
            <div class="table-container">
                <table id="connectionTable">
                    <thead>
                        <tr>
                            <th>Source IP:Port</th>
                            <th>Destination IP:Port</th>
                            <th>Protocol</th>
                            <th>Bytes</th>
                            <th>Packets</th>
                        </tr>
                    </thead>
                    <tbody>
                        {{range .AllConnections}}
                        <tr data-source-ip="{{.SrcIP}}" data-source-port="{{.SrcPort}}" data-dst-ip="{{.DstIP}}" data-dst-port="{{.DstPort}}" data-proto="{{.Protocol}}" data-proto-num="{{.ProtocolNum}}">
                            <td>{{.Source}}</td>
                            <td>{{.Destination}}</td>
                            <td>{{.Protocol}}</td>
                            <td>{{.Bytes}}</td>
                            <td>{{.Packets}}</td>
                        </tr>
                        {{end}}
                    </tbody>
                </table>
                <div class="pagination">
                    <button id="prevPage" class="pagination-btn">Previous</button>
                    <span id="pageInfo">Page 1 of 1</span>
                    <button id="nextPage" class="pagination-btn">Next</button>
                </div>
            </div>
        </div>

        <div class="timestamp">
            Generated on {{.Timestamp}}
        </div>
    </div>

    <script>
        // Connection table filtering and pagination functionality
        document.addEventListener('DOMContentLoaded', function() {
            const table = document.getElementById('connectionTable');
            const tbody = table.getElementsByTagName('tbody')[0];
            const rows = Array.from(tbody.getElementsByTagName('tr'));
            const filters = {
                srcIP: document.getElementById('srcIPFilter'),
                dstIP: document.getElementById('dstIPFilter'),
                srcPort: document.getElementById('srcPortFilter'),
                dstPort: document.getElementById('dstPortFilter'),
                proto: document.getElementById('protoFilter')
            };

            // Pagination elements
            const prevBtn = document.getElementById('prevPage');
            const nextBtn = document.getElementById('nextPage');
            const pageInfo = document.getElementById('pageInfo');

            let currentPage = 1;
            const rowsPerPage = 10;
            let filteredRows = [...rows];

            function updatePagination() {
                const totalPages = Math.ceil(filteredRows.length / rowsPerPage);
                if (totalPages === 0) {
                    pageInfo.textContent = "Page 0 of 0";
                    prevBtn.disabled = true;
                    nextBtn.disabled = true;
                    return;
                }
                pageInfo.textContent = "Page " + currentPage + " of " + totalPages;
                prevBtn.disabled = currentPage <= 1;
                nextBtn.disabled = currentPage >= totalPages;
            }

            function showPage(page) {
                const start = (page - 1) * rowsPerPage;
                const end = start + rowsPerPage;

                rows.forEach(row => {
                    row.style.display = 'none';
                });

                filteredRows.slice(start, end).forEach(row => {
                    row.style.display = '';
                });

                currentPage = page;
                updatePagination();
            }

            function filterTable() {
                const filterValues = {
                    srcIP: filters.srcIP.value.trim().toLowerCase(),
                    dstIP: filters.dstIP.value.trim().toLowerCase(),
                    srcPort: filters.srcPort.value.trim().toLowerCase(),
                    dstPort: filters.dstPort.value.trim().toLowerCase(),
                    proto: filters.proto.value.trim().toLowerCase()
                };

                filteredRows = rows.filter(row => {
                    const srcIP = (row.dataset.sourceIp || '').toLowerCase();
                    const srcPort = (row.dataset.sourcePort || '').toLowerCase();
                    const dstIP = (row.dataset.dstIp || '').toLowerCase();
                    const dstPort = (row.dataset.dstPort || '').toLowerCase();
                    const proto = (row.dataset.proto || '').toLowerCase();
                    const protoNum = (row.dataset.protoNum || '').toLowerCase();

                    return (!filterValues.srcIP || srcIP.includes(filterValues.srcIP)) &&
                           (!filterValues.dstIP || dstIP.includes(filterValues.dstIP)) &&
                           (!filterValues.srcPort || srcPort === filterValues.srcPort) &&
                           (!filterValues.dstPort || dstPort === filterValues.dstPort) &&
                           (!filterValues.proto || proto.includes(filterValues.proto) || protoNum === filterValues.proto);
                });

                showPage(1); // Reset to first page when filtering
            }

            // Add event listeners to all filter inputs
            Object.values(filters).forEach(filter => {
                filter.addEventListener('input', filterTable);
            });

            // Add pagination event listeners
            prevBtn.addEventListener('click', () => {
                if (currentPage > 1) {
                    showPage(currentPage - 1);
                }
            });

            nextBtn.addEventListener('click', () => {
                const totalPages = Math.ceil(filteredRows.length / rowsPerPage);
                if (currentPage < totalPages) {
                    showPage(currentPage + 1);
                }
            });

            // Initialize the table
            showPage(1);
        });
    </script>
</body>
</html>`

type htmlConnRow struct {
	SrcIP       string
	SrcPort     string
	DstIP       string
	DstPort     string
	Source      string
	Destination string
	Protocol    string
	ProtocolNum string
	Bytes       int64
	Packets     int
}

type htmlTopConnRow struct {
	Source      string
	Destination string
	Protocol    string
	Bytes       int64
	Packets     int
}

type htmlReportData struct {
	TotalPackets        int
	TotalBytes          int64
	AvgPacketSize       int64
	Duration            string
	TCPPackets          int
	UDPPackets          int
	EthernetPackets     int
	NonEthernetPackets  int
	TotalTCPConns       int
	AvgTCPConnsPerSec   string
	PeakTCPConnsPerSec  int
	MidStreamTCPPackets int
	TotalUDPConns       int
	AvgUDPConnsPerSec   string
	PeakUDPConnsPerSec  int
	AvgPacketsPerSecond string
	AvgThroughput       string
	ProtocolTypes       []struct {
		Name  string
		Count int
	}
	PacketSizeBars []struct {
		Height float64
		Label  string
		Count  int
	}
	PacketSizeStats []struct {
		Range string
		Count int
	}
	TopConnections []htmlTopConnRow
	TopSourceIPs   []struct {
		IP    string
		Count int
	}
	TopDestIPs []struct {
		IP    string
		Count int
	}
	AllConnections []htmlConnRow
	Timestamp      string
}

func generateHTMLReport(filename string) error {
	var avgPacketSize int64
	if totalPackets > 0 {
		avgPacketSize = totalBytes / int64(totalPackets)
	}

	duration := captureDuration()
	avgPacketsPerSecond := 0.0
	avgThroughput := 0.0
	if duration > 0 {
		secs := duration.Seconds()
		avgPacketsPerSecond = float64(totalPackets) / secs
		avgThroughput = float64(totalBytes) * 8 / 1_000_000 / secs
	}

	// Connection statistics
	totalTCPConns := 0
	peakTCPConnsPerSec := 0
	for _, count := range newTCPConnectionsCreated {
		totalTCPConns += count
		if count > peakTCPConnsPerSec {
			peakTCPConnsPerSec = count
		}
	}
	avgTCPConnsPerSec := 0.0
	if duration > 0 {
		avgTCPConnsPerSec = float64(totalTCPConns) / duration.Seconds()
	}

	totalUDPConns := 0
	peakUDPConnsPerSec := 0
	for _, count := range udpConnectionsStats {
		totalUDPConns += count
		if count > peakUDPConnsPerSec {
			peakUDPConnsPerSec = count
		}
	}
	avgUDPConnsPerSec := 0.0
	if duration > 0 {
		avgUDPConnsPerSec = float64(totalUDPConns) / duration.Seconds()
	}

	// Prepare packet size stats
	var packetSizeBars []struct {
		Height float64
		Label  string
		Count  int
	}
	var packetSizeStats []struct {
		Range string
		Count int
	}

	maxCount := 0
	for _, count := range packetLengthStats {
		if count > maxCount {
			maxCount = count
		}
	}

	var sizes []int
	for size := range packetLengthStats {
		sizes = append(sizes, size)
	}
	sort.Ints(sizes)

	for _, size := range sizes {
		count := packetLengthStats[size]
		height := 0.0
		if maxCount > 0 {
			height = float64(count) / float64(maxCount) * 100
		}
		label := formatPacketSizeBucket(size) + " bytes"
		packetSizeBars = append(packetSizeBars, struct {
			Height float64
			Label  string
			Count  int
		}{
			Height: height,
			Label:  label,
			Count:  count,
		})
		packetSizeStats = append(packetSizeStats, struct {
			Range string
			Count int
		}{
			Range: label,
			Count: count,
		})
	}

	// Prepare deterministic sorted connections for Top Connections and All Connections
	conns := sortedConnections()
	topN := 10
	if len(conns) < topN {
		topN = len(conns)
	}

	topConnections := make([]htmlTopConnRow, 0, topN)
	for i := 0; i < topN; i++ {
		conn := conns[i]
		topConnections = append(topConnections, htmlTopConnRow{
			Source:      formatHostPort(conn.srcAddr, conn.srcPort),
			Destination: formatHostPort(conn.dstAddr, conn.dstPort),
			Protocol:    protocolName(conn.protocol),
			Bytes:       conn.account.bytes,
			Packets:     conn.account.packets,
		})
	}

	allConnections := make([]htmlConnRow, 0, len(conns))
	for _, conn := range conns {
		allConnections = append(allConnections, htmlConnRow{
			SrcIP:       conn.srcAddr.String(),
			SrcPort:     strconv.Itoa(int(conn.srcPort)),
			DstIP:       conn.dstAddr.String(),
			DstPort:     strconv.Itoa(int(conn.dstPort)),
			Source:      formatHostPort(conn.srcAddr, conn.srcPort),
			Destination: formatHostPort(conn.dstAddr, conn.dstPort),
			Protocol:    protocolName(conn.protocol),
			ProtocolNum: strconv.Itoa(int(conn.protocol)),
			Bytes:       conn.account.bytes,
			Packets:     conn.account.packets,
		})
	}

	// Prepare top source IPs
	srcIPCounts := make(map[string]int)
	dstIPCounts := make(map[string]int)
	for _, conn := range conns {
		srcIPCounts[conn.srcAddr.String()]++
		dstIPCounts[conn.dstAddr.String()]++
	}

	type ipCount struct {
		ip    string
		count int
	}
	sortIPCounts := func(m map[string]int) []struct {
		IP    string
		Count int
	} {
		list := make([]ipCount, 0, len(m))
		for ip, count := range m {
			list = append(list, ipCount{ip, count})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].count != list[j].count {
				return list[i].count > list[j].count
			}
			return list[i].ip < list[j].ip
		})
		n := 10
		if len(list) < n {
			n = len(list)
		}
		out := make([]struct {
			IP    string
			Count int
		}, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, struct {
				IP    string
				Count int
			}{
				IP:    list[i].ip,
				Count: list[i].count,
			})
		}
		return out
	}

	topSourceIPs := sortIPCounts(srcIPCounts)
	topDestIPs := sortIPCounts(dstIPCounts)

	// Prepare protocol types with deterministic tie-breaker
	var protocolTypes []struct {
		Name  string
		Count int
	}
	for name, count := range etherType {
		protocolTypes = append(protocolTypes, struct {
			Name  string
			Count int
		}{
			Name:  name,
			Count: count,
		})
	}
	sort.Slice(protocolTypes, func(i, j int) bool {
		if protocolTypes[i].Count != protocolTypes[j].Count {
			return protocolTypes[i].Count > protocolTypes[j].Count
		}
		return protocolTypes[i].Name < protocolTypes[j].Name
	})

	// Prepare report data
	data := htmlReportData{
		TotalPackets:        totalPackets,
		TotalBytes:          totalBytes,
		AvgPacketSize:       avgPacketSize,
		Duration:            duration.String(),
		TCPPackets:          tcpStats["count"],
		UDPPackets:          udpStats["count"],
		EthernetPackets:     ethernetStats["count"],
		NonEthernetPackets:  ethernetStats["countErr"],
		TotalTCPConns:       totalTCPConns,
		AvgTCPConnsPerSec:   fmt.Sprintf("%.2f", avgTCPConnsPerSec),
		PeakTCPConnsPerSec:  peakTCPConnsPerSec,
		MidStreamTCPPackets: midStreamTCPPackets,
		TotalUDPConns:       totalUDPConns,
		AvgUDPConnsPerSec:   fmt.Sprintf("%.2f", avgUDPConnsPerSec),
		PeakUDPConnsPerSec:  peakUDPConnsPerSec,
		AvgPacketsPerSecond: fmt.Sprintf("%.2f", avgPacketsPerSecond),
		AvgThroughput:       fmt.Sprintf("%.2f", avgThroughput),
		ProtocolTypes:       protocolTypes,
		PacketSizeBars:      packetSizeBars,
		PacketSizeStats:     packetSizeStats,
		TopConnections:      topConnections,
		TopSourceIPs:        topSourceIPs,
		TopDestIPs:          topDestIPs,
		AllConnections:      allConnections,
		Timestamp:           time.Now().Format("2006-01-02 15:04:05"),
	}

	// Parse and execute template
	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("error parsing template: %v", err)
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("error creating file: %v", err)
	}

	if err := tmpl.Execute(file, data); err != nil {
		_ = file.Close()
		return fmt.Errorf("error executing template: %v", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("error closing file: %v", err)
	}

	return nil
}
