package main

import (
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
)

// exportFlowsCSV writes the supplied flows to a CSV file for spreadsheet or ticket attachment.
func exportFlowsCSV(filename string, conns []connection) error {
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("error creating CSV file: %w", err)
	}

	w := csv.NewWriter(file)
	header := []string{
		"src_ip",
		"src_port",
		"dst_ip",
		"dst_port",
		"protocol",
		"state",
		"c2s_bytes",
		"s2c_bytes",
		"total_bytes",
		"c2s_packets",
		"s2c_packets",
		"total_packets",
		"duration_ms",
		"flags",
		"wireshark_filter",
	}
	if err := w.Write(header); err != nil {
		_ = file.Close()
		return fmt.Errorf("error writing CSV header: %w", err)
	}

	for _, c := range conns {
		flags := "-"
		if c.protocol == ipProtoTCP {
			flags = c.flagsSeen.String()
		}
		row := []string{
			c.srcAddr.String(),
			strconv.Itoa(int(c.srcPort)),
			c.dstAddr.String(),
			strconv.Itoa(int(c.dstPort)),
			protocolName(c.protocol),
			c.stateLabel(),
			strconv.FormatInt(c.account.c2sBytes, 10),
			strconv.FormatInt(c.account.s2cBytes, 10),
			strconv.FormatInt(c.account.bytes, 10),
			strconv.Itoa(c.account.c2sPackets),
			strconv.Itoa(c.account.s2cPackets),
			strconv.Itoa(c.account.packets),
			strconv.FormatInt(c.duration().Milliseconds(), 10),
			flags,
			c.wiresharkFilter(),
		}
		if err := w.Write(row); err != nil {
			_ = file.Close()
			return fmt.Errorf("error writing CSV row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		_ = file.Close()
		return fmt.Errorf("error flushing CSV writer: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("error closing CSV file: %w", err)
	}

	return nil
}
