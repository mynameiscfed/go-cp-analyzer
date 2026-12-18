package main

import (
	"fmt"
	"html/template"
	"os"
	"path/filepath"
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
            --background-color: #1E1E1E;
            --text-color: #FFFFFF;
            --muted-color: #9CA3AF;
            --card-background: #2D2D2D;
            --border-color: #3D3D3D;
            --ok-color: #34D399;
            --warn-color: #F59E0B;
            --danger-color: #F87171;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            line-height: 1.5;
            margin: 0;
            padding: 20px;
            background-color: var(--background-color);
            color: var(--text-color);
        }

        .container {
            max-width: 1320px;
            margin: 0 auto;
        }

        h1 {
            color: var(--primary-color);
            text-align: center;
            margin-bottom: 1.5rem;
        }

        .card {
            background-color: var(--card-background);
            border-radius: 8px;
            padding: 1.25rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.2);
        }

        .card h2 {
            color: var(--primary-color);
            margin-top: 0;
            margin-bottom: 1rem;
        }

        .metric-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 0.85rem;
        }

        .metric {
            background-color: var(--background-color);
            padding: 0.85rem;
            border-radius: 4px;
            border: 1px solid var(--border-color);
        }

        .metric-label {
            color: var(--muted-color);
            font-size: 0.85rem;
            margin-bottom: 0.35rem;
        }

        .metric-value {
            font-size: 1.15rem;
            font-weight: bold;
            color: var(--primary-color);
        }

        .metric-sub {
            font-size: 0.8rem;
            color: var(--muted-color);
            margin-top: 0.2rem;
        }

        .metric-ok { color: var(--ok-color); }
        .metric-warn { color: var(--warn-color); }
        .metric-danger { color: var(--danger-color); }

        .badge {
            display: inline-block;
            padding: 0.15rem 0.45rem;
            border-radius: 4px;
            font-size: 0.78rem;
            font-weight: 600;
            background-color: #374151;
            color: var(--text-color);
        }
        .badge-reset { background-color: rgba(248, 113, 113, 0.2); color: var(--danger-color); }
        .badge-warn { background-color: rgba(245, 158, 11, 0.2); color: var(--warn-color); }
        .badge-ok { background-color: rgba(52, 211, 153, 0.2); color: var(--ok-color); }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 0.85rem;
        }

        th, td {
            padding: 0.65rem 0.75rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
            font-size: 0.9rem;
        }

        th {
            background-color: var(--card-background);
            color: var(--primary-color);
        }

        th.sortable {
            cursor: pointer;
            user-select: none;
        }

        th.sortable:hover {
            text-decoration: underline;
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

        .bar:hover { opacity: 0.8; }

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
            color: var(--muted-color);
            margin-top: 2rem;
        }

        .filter-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
            gap: 0.85rem;
            margin-bottom: 0.85rem;
        }

        .filter-item {
            display: flex;
            flex-direction: column;
        }

        .filter-item label {
            color: var(--muted-color);
            font-size: 0.85rem;
            margin-bottom: 0.35rem;
        }

        .filter-item input {
            background-color: var(--background-color);
            border: 1px solid var(--border-color);
            color: var(--text-color);
            padding: 0.45rem;
            border-radius: 4px;
            font-size: 0.9rem;
        }

        .filter-item input:focus {
            outline: none;
            border-color: var(--primary-color);
        }

        .preset-bar {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-bottom: 0.85rem;
        }

        .preset-btn, .copy-btn {
            background-color: var(--background-color);
            color: var(--text-color);
            border: 1px solid var(--border-color);
            padding: 0.35rem 0.7rem;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.82rem;
        }

        .preset-btn.active {
            background-color: var(--primary-color);
            border-color: var(--primary-color);
            color: #111827;
            font-weight: 600;
        }

        .copy-btn:hover, .preset-btn:hover {
            border-color: var(--primary-color);
        }

        .table-container {
            overflow-x: auto;
            margin-top: 0.75rem;
        }

        #connectionTable tbody tr:nth-child(even) {
            background-color: var(--background-color);
        }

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
            color: #111827;
            font-weight: 600;
            border: none;
            padding: 0.45rem 0.95rem;
            border-radius: 4px;
            cursor: pointer;
            font-size: 0.9rem;
        }

        .pagination-btn:disabled {
            background-color: var(--border-color);
            color: var(--muted-color);
            cursor: not-allowed;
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
                    <div class="metric-label">Capture File</div>
                    <div class="metric-value">{{.CaptureFile}}</div>
                    <div class="metric-sub">{{.CaptureWindow}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Total Packets</div>
                    <div class="metric-value">{{.TotalPackets}}</div>
                    <div class="metric-sub">Truncated: {{.TruncatedPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Total Bytes</div>
                    <div class="metric-value">{{.TotalBytes}}</div>
                    <div class="metric-sub">{{.TotalBytesHuman}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Average Packet Size</div>
                    <div class="metric-value">{{.AvgPacketSize}} bytes</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Capture Duration</div>
                    <div class="metric-value">{{.Duration}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Packets/Second</div>
                    <div class="metric-value">{{.AvgPacketsPerSecond}} avg</div>
                    <div class="metric-sub">Peak: {{.PeakPPS}} pps</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Throughput</div>
                    <div class="metric-value">{{.AvgThroughput}} Mbps</div>
                    <div class="metric-sub">Peak: {{.PeakThroughput}} Mbps</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Health &amp; Anomalies</h2>
            <div class="metric-grid">
                <div class="metric">
                    <div class="metric-label">TCP RST Flows</div>
                    <div class="metric-value {{if gt .Anomalies.ResetFlows 0}}metric-danger{{else}}metric-ok{{end}}">{{.Anomalies.ResetFlows}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Unanswered SYNs</div>
                    <div class="metric-value {{if gt .Anomalies.UnansweredSYNs 0}}metric-warn{{else}}metric-ok{{end}}">{{.Anomalies.UnansweredSYNs}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Asymmetric / One-Way Flows</div>
                    <div class="metric-value {{if gt .Anomalies.AsymmetricFlows 0}}metric-warn{{else}}metric-ok{{end}}">{{.Anomalies.AsymmetricFlows}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Mid-stream TCP Packets (no SYN)</div>
                    <div class="metric-value {{if gt .Anomalies.MidStreamTCPPackets 0}}metric-warn{{else}}metric-ok{{end}}">{{.Anomalies.MidStreamTCPPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">Truncated Packets (snaplen)</div>
                    <div class="metric-value {{if gt .Anomalies.TruncatedPackets 0}}metric-danger{{else}}metric-ok{{end}}">{{.Anomalies.TruncatedPackets}}</div>
                </div>
                <div class="metric">
                    <div class="metric-label">ICMP Error Packets</div>
                    <div class="metric-value {{if gt .Anomalies.ICMPErrors 0}}metric-warn{{else}}metric-ok{{end}}">{{.Anomalies.ICMPErrors}}</div>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Protocol &amp; L2–L4 Diagnostics</h2>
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
                <div class="metric">
                    <div class="metric-label">TCP Handshake Ratio</div>
                    <div class="metric-value">{{.HandshakeRatio}}%</div>
                    <div class="metric-sub">SYN: {{.SYNCount}} / SYN-ACK: {{.SYNACKCount}} / RST: {{.RSTCount}}</div>
                </div>
            </div>
            <table>
                <tr>
                    <th>Protocol / EtherType</th>
                    <th>Count</th>
                </tr>
                {{range .ProtocolTypes}}
                <tr>
                    <td>{{.Name}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
            {{if .VLANStats}}
            <table>
                <tr>
                    <th>802.1Q VLAN ID</th>
                    <th>Packets</th>
                </tr>
                {{range .VLANStats}}
                <tr>
                    <td>VLAN {{.ID}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
            {{end}}
            {{if .ARPICMPStats}}
            <table>
                <tr>
                    <th>Control Plane (ARP / ICMP)</th>
                    <th>Count</th>
                </tr>
                {{range .ARPICMPStats}}
                <tr>
                    <td>{{.Name}}</td>
                    <td>{{.Count}}</td>
                </tr>
                {{end}}
            </table>
            {{end}}
        </div>

        <div class="card">
            <h2>Top Services / Destination Ports</h2>
            <table>
                <tr>
                    <th>Service</th>
                    <th>Bytes</th>
                    <th>Packets</th>
                    <th>Flows</th>
                </tr>
                {{range .TopServices}}
                <tr>
                    <td>{{.Key}}</td>
                    <td>{{.Bytes}}</td>
                    <td>{{.Packets}}</td>
                    <td>{{.Flows}}</td>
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
                    <th>State</th>
                    <th>C→S</th>
                    <th>S→C</th>
                    <th>Total Bytes</th>
                    <th>Packets</th>
                    <th>Duration</th>
                </tr>
                {{range .TopConnections}}
                <tr>
                    <td>{{.Source}}</td>
                    <td>{{.Destination}}</td>
                    <td>{{.Protocol}}</td>
                    <td><span class="badge {{.BadgeClass}}">{{.State}}</span></td>
                    <td>{{.C2SBytes}}</td>
                    <td>{{.S2CBytes}}</td>
                    <td>{{.Bytes}}</td>
                    <td>{{.Packets}}</td>
                    <td>{{.Duration}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Top Source IPs</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Flows</th>
                    <th>Total Bytes</th>
                    <th>Packets</th>
                </tr>
                {{range .TopSourceIPs}}
                <tr>
                    <td>{{.IP}}</td>
                    <td>{{.Count}}</td>
                    <td>{{.Bytes}}</td>
                    <td>{{.Packets}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>Top Destination IPs</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Flows</th>
                    <th>Total Bytes</th>
                    <th>Packets</th>
                </tr>
                {{range .TopDestIPs}}
                <tr>
                    <td>{{.IP}}</td>
                    <td>{{.Count}}</td>
                    <td>{{.Bytes}}</td>
                    <td>{{.Packets}}</td>
                </tr>
                {{end}}
            </table>
        </div>

        <div class="card">
            <h2>All Connections</h2>
            <div class="preset-bar">
                <button class="preset-btn active" data-preset="all">All</button>
                <button class="preset-btn" data-preset="reset">RST Flows</button>
                <button class="preset-btn" data-preset="unanswered">Unanswered SYNs</button>
                <button class="preset-btn" data-preset="asymmetric">Asymmetric (1-way)</button>
                <button class="preset-btn" data-preset="ipv6">IPv6</button>
            </div>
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
                    <input type="text" id="protoFilter" placeholder="TCP, UDP, 6, 17">
                </div>
            </div>
            <div class="table-container">
                <table id="connectionTable">
                    <thead>
                        <tr>
                            <th>Source IP:Port</th>
                            <th>Destination IP:Port</th>
                            <th>Protocol</th>
                            <th class="sortable" data-sort="state">State</th>
                            <th>C→S</th>
                            <th>S→C</th>
                            <th class="sortable" data-sort="bytes">Bytes</th>
                            <th class="sortable" data-sort="packets">Packets</th>
                            <th class="sortable" data-sort="duration">Duration</th>
                            <th>Wireshark</th>
                        </tr>
                    </thead>
                    <tbody>
                        {{range .AllConnections}}
                        <tr data-source-ip="{{.SrcIP}}" data-source-port="{{.SrcPort}}" data-dst-ip="{{.DstIP}}" data-dst-port="{{.DstPort}}" data-proto="{{.Protocol}}" data-proto-num="{{.ProtocolNum}}" data-state="{{.State}}" data-reset="{{.IsReset}}" data-unanswered="{{.IsUnanswered}}" data-asymmetric="{{.IsAsymmetric}}" data-ipv6="{{.IsIPv6}}" data-bytes="{{.Bytes}}" data-packets="{{.Packets}}" data-duration-ms="{{.DurationMs}}">
                            <td>{{.Source}}</td>
                            <td>{{.Destination}}</td>
                            <td>{{.Protocol}}</td>
                            <td><span class="badge {{.BadgeClass}}">{{.State}}</span></td>
                            <td>{{.C2SBytes}}</td>
                            <td>{{.S2CBytes}}</td>
                            <td>{{.Bytes}}</td>
                            <td>{{.Packets}}</td>
                            <td>{{.Duration}}</td>
                            <td><button class="copy-btn" data-filter="{{.WiresharkFilter}}">Copy</button></td>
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
        document.addEventListener('DOMContentLoaded', function() {
            const table = document.getElementById('connectionTable');
            const tbody = table.getElementsByTagName('tbody')[0];
            let rows = Array.from(tbody.getElementsByTagName('tr'));
            const filters = {
                srcIP: document.getElementById('srcIPFilter'),
                dstIP: document.getElementById('dstIPFilter'),
                srcPort: document.getElementById('srcPortFilter'),
                dstPort: document.getElementById('dstPortFilter'),
                proto: document.getElementById('protoFilter')
            };
            const presetBtns = Array.from(document.querySelectorAll('.preset-btn'));
            const sortHeaders = Array.from(document.querySelectorAll('th.sortable'));

            const prevBtn = document.getElementById('prevPage');
            const nextBtn = document.getElementById('nextPage');
            const pageInfo = document.getElementById('pageInfo');

            let activePreset = 'all';
            let sortCol = 'bytes';
            let sortDesc = true;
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
                    if (activePreset === 'reset' && row.dataset.reset !== 'true') return false;
                    if (activePreset === 'unanswered' && row.dataset.unanswered !== 'true') return false;
                    if (activePreset === 'asymmetric' && row.dataset.asymmetric !== 'true') return false;
                    if (activePreset === 'ipv6' && row.dataset.ipv6 !== 'true') return false;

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

                showPage(1);
            }

            function sortRows(col) {
                if (sortCol === col) {
                    sortDesc = !sortDesc;
                } else {
                    sortCol = col;
                    sortDesc = true;
                }
                rows.sort((a, b) => {
                    let av, bv;
                    if (col === 'bytes') {
                        av = Number(a.dataset.bytes || 0);
                        bv = Number(b.dataset.bytes || 0);
                    } else if (col === 'packets') {
                        av = Number(a.dataset.packets || 0);
                        bv = Number(b.dataset.packets || 0);
                    } else if (col === 'duration') {
                        av = Number(a.dataset.durationMs || 0);
                        bv = Number(b.dataset.durationMs || 0);
                    } else {
                        av = (a.dataset.state || '').toLowerCase();
                        bv = (b.dataset.state || '').toLowerCase();
                    }
                    if (av < bv) return sortDesc ? 1 : -1;
                    if (av > bv) return sortDesc ? -1 : 1;
                    return 0;
                });
                rows.forEach(r => tbody.appendChild(r));
                filterTable();
            }

            presetBtns.forEach(btn => {
                btn.addEventListener('click', () => {
                    activePreset = btn.dataset.preset || 'all';
                    presetBtns.forEach(b => b.classList.toggle('active', b === btn));
                    filterTable();
                });
            });

            sortHeaders.forEach(th => {
                th.addEventListener('click', () => {
                    sortRows(th.dataset.sort);
                });
            });

            tbody.addEventListener('click', e => {
                const btn = e.target.closest('.copy-btn');
                if (!btn) return;
                const expr = btn.dataset.filter || '';
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(expr);
                    btn.textContent = 'Copied';
                    setTimeout(() => { btn.textContent = 'Copy'; }, 1200);
                } else {
                    window.prompt('Wireshark filter:', expr);
                }
            });

            Object.values(filters).forEach(filter => {
                filter.addEventListener('input', filterTable);
            });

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

            showPage(1);
        });
    </script>
</body>
</html>`

type htmlConnRow struct {
	SrcIP           string
	SrcPort         string
	DstIP           string
	DstPort         string
	Source          string
	Destination     string
	Protocol        string
	ProtocolNum     string
	State           string
	BadgeClass      string
	C2SBytes        string
	S2CBytes        string
	Bytes           int64
	Packets         int
	Duration        string
	DurationMs      int64
	IsReset         bool
	IsUnanswered    bool
	IsAsymmetric    bool
	IsIPv6          bool
	WiresharkFilter string
}

type htmlTopConnRow struct {
	Source      string
	Destination string
	Protocol    string
	State       string
	BadgeClass  string
	C2SBytes    string
	S2CBytes    string
	Bytes       int64
	Packets     int
	Duration    string
}

type htmlReportData struct {
	CaptureFile         string
	CaptureWindow       string
	TotalPackets        int
	TruncatedPackets    int
	TotalBytes          int64
	TotalBytesHuman     string
	AvgPacketSize       int64
	Duration            string
	TCPPackets          int
	UDPPackets          int
	EthernetPackets     int
	NonEthernetPackets  int
	HandshakeRatio      string
	SYNCount            int
	SYNACKCount         int
	RSTCount            int
	TotalTCPConns       int
	AvgTCPConnsPerSec   string
	PeakTCPConnsPerSec  int
	MidStreamTCPPackets int
	TotalUDPConns       int
	AvgUDPConnsPerSec   string
	PeakUDPConnsPerSec  int
	AvgPacketsPerSecond string
	PeakPPS             int
	AvgThroughput       string
	PeakThroughput      string
	Anomalies           anomalySummary
	ProtocolTypes       []struct {
		Name  string
		Count int
	}
	VLANStats []struct {
		ID    uint16
		Count int
	}
	ARPICMPStats []struct {
		Name  string
		Count int
	}
	TopServices    []talkerStat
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
		IP      string
		Count   int
		Bytes   string
		Packets int
	}
	TopDestIPs []struct {
		IP      string
		Count   int
		Bytes   string
		Packets int
	}
	AllConnections []htmlConnRow
	Timestamp      string
}

func badgeClassForConn(c *connection) string {
	if c.isReset() {
		return "badge-reset"
	}
	if c.isUnansweredSYN() {
		return "badge-warn"
	}
	if c.connState == StateEstablished {
		return "badge-ok"
	}
	return ""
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
	peakPPS, _ := peakPerSecondInt(ppsStats)
	peakMbps, _ := peakThroughputMbps(bpsStats)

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

	// Prepare deterministic sorted connections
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
			State:       conn.stateLabel(),
			BadgeClass:  badgeClassForConn(conn),
			C2SBytes:    formatBytes(conn.account.c2sBytes),
			S2CBytes:    formatBytes(conn.account.s2cBytes),
			Bytes:       conn.account.bytes,
			Packets:     conn.account.packets,
			Duration:    formatDurationShort(conn.duration()),
		})
	}

	allConnections := make([]htmlConnRow, 0, len(conns))
	for _, conn := range conns {
		allConnections = append(allConnections, htmlConnRow{
			SrcIP:           conn.srcAddr.String(),
			SrcPort:         strconv.Itoa(int(conn.srcPort)),
			DstIP:           conn.dstAddr.String(),
			DstPort:         strconv.Itoa(int(conn.dstPort)),
			Source:          formatHostPort(conn.srcAddr, conn.srcPort),
			Destination:     formatHostPort(conn.dstAddr, conn.dstPort),
			Protocol:        protocolName(conn.protocol),
			ProtocolNum:     strconv.Itoa(int(conn.protocol)),
			State:           conn.stateLabel(),
			BadgeClass:      badgeClassForConn(conn),
			C2SBytes:        formatBytes(conn.account.c2sBytes),
			S2CBytes:        formatBytes(conn.account.s2cBytes),
			Bytes:           conn.account.bytes,
			Packets:         conn.account.packets,
			Duration:        formatDurationShort(conn.duration()),
			DurationMs:      conn.duration().Milliseconds(),
			IsReset:         conn.isReset(),
			IsUnanswered:    conn.isUnansweredSYN(),
			IsAsymmetric:    conn.isAsymmetric(),
			IsIPv6:          conn.isIPv6(),
			WiresharkFilter: conn.wiresharkFilter(),
		})
	}

	toTalkerHTML := func(stats []talkerStat) []struct {
		IP      string
		Count   int
		Bytes   string
		Packets int
	} {
		out := make([]struct {
			IP      string
			Count   int
			Bytes   string
			Packets int
		}, 0, len(stats))
		for _, s := range stats {
			out = append(out, struct {
				IP      string
				Count   int
				Bytes   string
				Packets int
			}{
				IP:      s.Key,
				Count:   s.Flows,
				Bytes:   formatBytes(s.Bytes),
				Packets: s.Packets,
			})
		}
		return out
	}

	topSourceIPs := toTalkerHTML(topTalkers("src", metricFlows, 10))
	topDestIPs := toTalkerHTML(topTalkers("dst", metricFlows, 10))

	// Protocol types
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

	// VLANs
	var vlans []struct {
		ID    uint16
		Count int
	}
	for id, count := range vlanStats {
		vlans = append(vlans, struct {
			ID    uint16
			Count int
		}{ID: id, Count: count})
	}
	sort.Slice(vlans, func(i, j int) bool {
		return vlans[i].ID < vlans[j].ID
	})

	// ARP & ICMP
	var arpICMP []struct {
		Name  string
		Count int
	}
	for op, count := range arpStats {
		arpICMP = append(arpICMP, struct {
			Name  string
			Count int
		}{Name: "ARP " + op, Count: count})
	}
	for name, count := range icmpStats {
		arpICMP = append(arpICMP, struct {
			Name  string
			Count int
		}{Name: name, Count: count})
	}
	sort.Slice(arpICMP, func(i, j int) bool {
		if arpICMP[i].Count != arpICMP[j].Count {
			return arpICMP[i].Count > arpICMP[j].Count
		}
		return arpICMP[i].Name < arpICMP[j].Name
	})

	capName := "capture"
	if captureFile != "" {
		capName = filepath.Base(captureFile)
	}
	capWindow := "n/a"
	if hasPacketTime {
		capWindow = fmt.Sprintf("%s → %s UTC",
			firstPacketTime.UTC().Format("2006-01-02 15:04:05"),
			lastPacketTime.UTC().Format("15:04:05"))
	}

	data := htmlReportData{
		CaptureFile:         capName,
		CaptureWindow:       capWindow,
		TotalPackets:        totalPackets,
		TruncatedPackets:    truncatedPackets,
		TotalBytes:          totalBytes,
		TotalBytesHuman:     formatBytes(totalBytes),
		AvgPacketSize:       avgPacketSize,
		Duration:            duration.String(),
		TCPPackets:          tcpStats["count"],
		UDPPackets:          udpStats["count"],
		EthernetPackets:     ethernetStats["count"],
		NonEthernetPackets:  ethernetStats["countErr"],
		HandshakeRatio:      fmt.Sprintf("%.1f", tcpHandshakeRatio()),
		SYNCount:            tcpFlagCounts["SYN"],
		SYNACKCount:         tcpFlagCounts["SYN-ACK"],
		RSTCount:            tcpFlagCounts["RST"],
		TotalTCPConns:       totalTCPConns,
		AvgTCPConnsPerSec:   fmt.Sprintf("%.2f", avgTCPConnsPerSec),
		PeakTCPConnsPerSec:  peakTCPConnsPerSec,
		MidStreamTCPPackets: midStreamTCPPackets,
		TotalUDPConns:       totalUDPConns,
		AvgUDPConnsPerSec:   fmt.Sprintf("%.2f", avgUDPConnsPerSec),
		PeakUDPConnsPerSec:  peakUDPConnsPerSec,
		AvgPacketsPerSecond: fmt.Sprintf("%.2f", avgPacketsPerSecond),
		PeakPPS:             peakPPS,
		AvgThroughput:       fmt.Sprintf("%.2f", avgThroughput),
		PeakThroughput:      fmt.Sprintf("%.2f", peakMbps),
		Anomalies:           computeAnomalies(),
		ProtocolTypes:       protocolTypes,
		VLANStats:           vlans,
		ARPICMPStats:        arpICMP,
		TopServices:         topTalkers("service", metricBytes, 10),
		PacketSizeBars:      packetSizeBars,
		PacketSizeStats:     packetSizeStats,
		TopConnections:      topConnections,
		TopSourceIPs:        topSourceIPs,
		TopDestIPs:          topDestIPs,
		AllConnections:      allConnections,
		Timestamp:           time.Now().Format("2006-01-02 15:04:05"),
	}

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
