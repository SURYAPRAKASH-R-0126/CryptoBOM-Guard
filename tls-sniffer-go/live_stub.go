//go:build !windows

package main

import (
	"fmt"
	"time"
)

// ListInterfaces reports that direct Npcap DLL capture is Windows-only.
func ListInterfaces() error {
	return fmt.Errorf("live Npcap capture is Windows-only; use --pcap <file.pcap> on Linux/macOS")
}

// CaptureLive reports that direct Npcap DLL capture is Windows-only.
func CaptureLive(_ string, _ time.Duration) ([]*TLSFinding, int, error) {
	return nil, 0, fmt.Errorf("live Npcap capture is Windows-only; use --pcap <file.pcap> on Linux/macOS")
}
