package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
)

// FlowTracker reassembles directional TCP payloads and correlates client/server TLS handshakes.
type FlowTracker struct {
	streams  map[string][]byte // "src->dst" => concatenated payload
	findings map[string]*TLSFinding
}

func NewFlowTracker() *FlowTracker {
	return &FlowTracker{
		streams:  make(map[string][]byte),
		findings: make(map[string]*TLSFinding),
	}
}

func canonicalFlowKey(src, dst string) string {
	if src < dst {
		return src + "<->" + dst
	}
	return dst + "<->" + src
}

// FeedPacket decodes Ethernet / Null-loopback / Raw IPv4 -> TCP payload and buffers it.
func (ft *FlowTracker) FeedPacket(linkType uint32, pkt []byte) {
	ipData, ok := stripLinkHeader(linkType, pkt)
	if !ok || len(ipData) < 20 {
		return
	}
	version := ipData[0] >> 4
	var srcIP, dstIP net.IP
	var proto byte
	var tcp []byte

	switch version {
	case 4:
		ihl := int(ipData[0]&0x0F) * 4
		if len(ipData) < ihl+20 {
			return
		}
		proto = ipData[9]
		srcIP = net.IP(ipData[12:16])
		dstIP = net.IP(ipData[16:20])
		tcp = ipData[ihl:]
	case 6:
		if len(ipData) < 60 {
			return
		}
		proto = ipData[6]
		srcIP = net.IP(ipData[8:24])
		dstIP = net.IP(ipData[24:40])
		tcp = ipData[40:]
	default:
		return
	}

	if proto != 6 || len(tcp) < 20 { // TCP only
		return
	}
	srcPort := binary.BigEndian.Uint16(tcp[0:2])
	dstPort := binary.BigEndian.Uint16(tcp[2:4])
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || dataOffset > len(tcp) {
		return
	}
	payload := tcp[dataOffset:]
	if len(payload) == 0 {
		return
	}

	src := fmt.Sprintf("%s:%d", srcIP.String(), srcPort)
	dst := fmt.Sprintf("%s:%d", dstIP.String(), dstPort)
	dirKey := src + "->" + dst
	// Cap buffer per direction so long captures stay lightweight
	if len(ft.streams[dirKey]) < 128*1024 {
		ft.streams[dirKey] = append(ft.streams[dirKey], payload...)
	}

	flowKey := canonicalFlowKey(src, dst)
	if _, exists := ft.findings[flowKey]; !exists {
		ft.findings[flowKey] = &TLSFinding{ClientAddr: src, ServerAddr: dst}
	}
}

// Results parses all buffered TCP streams and returns discovered TLS handshakes.
func (ft *FlowTracker) Results() []*TLSFinding {
	dirKeys := make([]string, 0, len(ft.streams))
	for k := range ft.streams {
		dirKeys = append(dirKeys, k)
	}
	sort.Strings(dirKeys)

	parsed := make(map[string]*TLSFinding)
	for _, dirKey := range dirKeys {
		payload := ft.streams[dirKey]
		if len(payload) < 5 || payload[0] != 0x16 {
			continue
		}
		var src, dst string
		_, _ = fmt.Sscanf(dirKey, "%s", &src)
		parts := splitArrow(dirKey)
		if len(parts) != 2 {
			continue
		}
		src, dst = parts[0], parts[1]
		flowKey := canonicalFlowKey(src, dst)
		f, ok := parsed[flowKey]
		if !ok {
			f = &TLSFinding{}
			parsed[flowKey] = f
		}
		beforeClient := f.ClientVersion
		beforeServer := f.ServerVersion
		if ParseTLSStream(payload, f) {
			if f.ClientVersion != beforeClient {
				f.ClientAddr = src
				f.ServerAddr = dst
			}
			if f.ServerVersion != beforeServer {
				f.ServerAddr = src
				f.ClientAddr = dst
			}
		}
	}

	var results []*TLSFinding
	for _, f := range parsed {
		if f.ClientVersion != "" || f.ServerVersion != "" || len(f.Certificates) > 0 {
			results = append(results, f)
		}
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].ServerAddr < results[j].ServerAddr
	})
	return results
}

func splitArrow(s string) []string {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '-' && s[i+1] == '>' {
			return []string{s[:i], s[i+2:]}
		}
	}
	return nil
}

func stripLinkHeader(linkType uint32, pkt []byte) ([]byte, bool) {
	switch linkType {
	case 1: // LINKTYPE_ETHERNET
		if len(pkt) < 14 {
			return nil, false
		}
		etherType := binary.BigEndian.Uint16(pkt[12:14])
		offset := 14
		if etherType == 0x8100 && len(pkt) >= 18 { // VLAN tag
			etherType = binary.BigEndian.Uint16(pkt[16:18])
			offset = 18
		}
		if etherType != 0x0800 && etherType != 0x86DD {
			return nil, false
		}
		return pkt[offset:], true
	case 0: // LINKTYPE_NULL (loopback)
		if len(pkt) < 4 {
			return nil, false
		}
		return pkt[4:], true
	case 101: // LINKTYPE_RAW
		return pkt, true
	default:
		return nil, false
	}
}

// ReadPCAP parses a standard libpcap (.pcap) file and returns all TLS findings.
func ReadPCAP(path string) ([]*TLSFinding, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	var ghdr [24]byte
	if _, err := io.ReadFull(f, ghdr[:]); err != nil {
		return nil, 0, fmt.Errorf("read pcap global header: %w", err)
	}

	var order binary.ByteOrder
	magic := binary.LittleEndian.Uint32(ghdr[0:4])
	switch magic {
	case 0xA1B2C3D4, 0xA1B23C4D:
		order = binary.LittleEndian
	case 0xD4C3B2A1, 0x4D3CB2A1:
		order = binary.BigEndian
	default:
		return nil, 0, fmt.Errorf("unsupported pcap magic 0x%08X (save capture in standard .pcap format)", magic)
	}
	linkType := order.Uint32(ghdr[20:24])

	tracker := NewFlowTracker()
	count := 0
	var phdr [16]byte
	for {
		if _, err := io.ReadFull(f, phdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, count, err
		}
		inclLen := order.Uint32(phdr[8:12])
		if inclLen > 65535 {
			break
		}
		pkt := make([]byte, inclLen)
		if _, err := io.ReadFull(f, pkt); err != nil {
			break
		}
		tracker.FeedPacket(linkType, pkt)
		count++
	}
	return tracker.Results(), count, nil
}

// WriteDemoPCAP writes a realistic standard .pcap file with Ethernet + IPv4 + TCP frames.
func WriteDemoPCAP(path string, packets [][]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], 1) // Ethernet
	if _, err := f.Write(ghdr[:]); err != nil {
		return err
	}

	var phdr [16]byte
	for i, pkt := range packets {
		binary.LittleEndian.PutUint32(phdr[0:4], uint32(1735390000+i))
		binary.LittleEndian.PutUint32(phdr[4:8], 0)
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(phdr[12:16], uint32(len(pkt)))
		if _, err := f.Write(phdr[:]); err != nil {
			return err
		}
		if _, err := f.Write(pkt); err != nil {
			return err
		}
	}
	return nil
}
