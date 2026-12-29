//go:build windows

package main

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const npcapDLLPath = `C:\Windows\System32\Npcap\wpcap.dll`

var (
	wpcap               = syscall.NewLazyDLL(npcapDLLPath)
	procPcapFindAllDevs = wpcap.NewProc("pcap_findalldevs")
	procPcapFreeAllDevs = wpcap.NewProc("pcap_freealldevs")
	procPcapOpenLive    = wpcap.NewProc("pcap_open_live")
	procPcapNextEx      = wpcap.NewProc("pcap_next_ex")
	procPcapClose       = wpcap.NewProc("pcap_close")
	procPcapDataLink    = wpcap.NewProc("pcap_datalink")
)

type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   uintptr
	Flags       uint32
}

type pcapPktHdr struct {
	TvSec  int32
	TvUsec int32
	CapLen uint32
	Len    uint32
}

func cStringToGo(ptr *byte) string {
	if ptr == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); i < 512; i++ {
		ch := *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(ptr)) + i))
		if ch == 0 {
			break
		}
		b = append(b, ch)
	}
	return string(b)
}

func bytesToCString(s string) (*byte, error) {
	return syscall.BytePtrFromString(s)
}

// ListInterfaces enumerates Npcap capture interfaces without requiring cgo or MinGW.
func ListInterfaces() error {
	if err := wpcap.Load(); err != nil {
		return fmt.Errorf("failed to load Npcap (%s): %w", npcapDLLPath, err)
	}
	var alldevs *pcapIf
	var errbuf [256]byte
	ret, _, _ := procPcapFindAllDevs.Call(uintptr(unsafe.Pointer(&alldevs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(ret) != 0 {
		return fmt.Errorf("pcap_findalldevs error: %s", cStringToGo(&errbuf[0]))
	}
	defer procPcapFreeAllDevs.Call(uintptr(unsafe.Pointer(alldevs)))

	if alldevs == nil {
		fmt.Println("No Npcap interfaces found. Try running from an Administrator terminal.")
		return nil
	}
	fmt.Println("Available Npcap capture interfaces:")
	idx := 1
	for d := alldevs; d != nil; d = d.Next {
		fmt.Printf("  %d. %s\n     %s\n", idx, cStringToGo(d.Name), cStringToGo(d.Description))
		idx++
	}
	return nil
}

// CaptureLive passively sniffs packets from an Npcap interface for `duration` seconds.
func CaptureLive(iface string, duration time.Duration) ([]*TLSFinding, int, error) {
	if err := wpcap.Load(); err != nil {
		return nil, 0, fmt.Errorf("failed to load Npcap (%s): %w", npcapDLLPath, err)
	}
	devPtr, err := bytesToCString(iface)
	if err != nil {
		return nil, 0, err
	}
	var errbuf [256]byte
	handle, _, _ := procPcapOpenLive.Call(
		uintptr(unsafe.Pointer(devPtr)),
		65535, // snaplen
		1,     // promiscuous mode
		500,   // read timeout (ms)
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if handle == 0 {
		return nil, 0, fmt.Errorf("pcap_open_live failed (run as Administrator if needed): %s", cStringToGo(&errbuf[0]))
	}
	defer procPcapClose.Call(handle)

	linkRet, _, _ := procPcapDataLink.Call(handle)
	linkType := uint32(linkRet)
	tracker := NewFlowTracker()
	deadline := time.Now().Add(duration)
	count := 0

	fmt.Printf("Listening passively on %s for %s (linkType=%d)...\n", iface, duration, linkType)
	for time.Now().Before(deadline) {
		var hdr *pcapPktHdr
		var data *byte
		rc, _, _ := procPcapNextEx.Call(
			handle,
			uintptr(unsafe.Pointer(&hdr)),
			uintptr(unsafe.Pointer(&data)),
		)
		res := int32(rc)
		if res == 1 && hdr != nil && data != nil {
			pkt := unsafe.Slice(data, hdr.CapLen)
			buf := make([]byte, len(pkt))
			copy(buf, pkt)
			tracker.FeedPacket(linkType, buf)
			count++
		} else if res < 0 {
			break
		}
	}
	return tracker.Results(), count, nil
}
