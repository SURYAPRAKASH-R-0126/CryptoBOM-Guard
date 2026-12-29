package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func buildEthIPv4TCP(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800) // IPv4

	ipLen := 20 + 20 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64 // TTL
	ip[9] = 6  // TCP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50 // Data offset = 5 (20 bytes)
	tcp[13] = 0x18 // PSH + ACK

	pkt := make([]byte, 0, len(eth)+len(ip)+len(tcp)+len(payload))
	pkt = append(pkt, eth...)
	pkt = append(pkt, ip...)
	pkt = append(pkt, tcp...)
	pkt = append(pkt, payload...)
	return pkt
}

func wrapTLSHandshake(hsType byte, body []byte) []byte {
	hs := make([]byte, 4+len(body))
	hs[0] = hsType
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	binary.BigEndian.PutUint16(rec[1:3], 0x0303)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func generateDemoPCAP(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	// Real self-signed RSA-1024 cert so x509.ParseCertificate decodes real DER bytes
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "payment.internal", Organization: []string{"Demo Corp"}},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}

	// Build ClientHello with SNI "payment.internal" + weak offered suites
	sniHost := []byte("payment.internal")
	sniExtBody := make([]byte, 5+len(sniHost))
	binary.BigEndian.PutUint16(sniExtBody[0:2], uint16(3+len(sniHost)))
	sniExtBody[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExtBody[3:5], uint16(len(sniHost)))
	copy(sniExtBody[5:], sniHost)

	exts := make([]byte, 4+len(sniExtBody))
	binary.BigEndian.PutUint16(exts[0:2], 0x0000)
	binary.BigEndian.PutUint16(exts[2:4], uint16(len(sniExtBody)))
	copy(exts[4:], sniExtBody)

	chBody := make([]byte, 0, 128)
	chBody = append(chBody, 0x03, 0x03)              // TLS 1.2
	chBody = append(chBody, make([]byte, 32)...)     // client random
	chBody = append(chBody, 0x00)                    // session id len = 0
	chBody = append(chBody, 0x00, 0x04)              // 2 cipher suites
	chBody = append(chBody, 0x00, 0x0A, 0xC0, 0x2F)  // 3DES + ECDHE-RSA-AES128-GCM
	chBody = append(chBody, 0x01, 0x00)              // compression = null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	chBody = append(chBody, extLen...)
	chBody = append(chBody, exts...)

	// Build ServerHello selecting legacy TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000A)
	shBody := make([]byte, 0, 48)
	shBody = append(shBody, 0x03, 0x03)          // TLS 1.2
	shBody = append(shBody, make([]byte, 32)...) // server random
	shBody = append(shBody, 0x00)                // session id len = 0
	shBody = append(shBody, 0x00, 0x0A)          // TLS_RSA_WITH_3DES_EDE_CBC_SHA
	shBody = append(shBody, 0x00)                // compression = null

	// Build Certificate handshake message wrapping the real DER X.509 cert
	certList := make([]byte, 3+len(der))
	certList[0] = byte(len(der) >> 16)
	certList[1] = byte(len(der) >> 8)
	certList[2] = byte(len(der))
	copy(certList[3:], der)

	certBody := make([]byte, 3+len(certList))
	certBody[0] = byte(len(certList) >> 16)
	certBody[1] = byte(len(certList) >> 8)
	certBody[2] = byte(len(certList))
	copy(certBody[3:], certList)

	clientIP := net.ParseIP("10.0.0.15")
	serverIP := net.ParseIP("10.0.0.42")
	pkts := [][]byte{
		buildEthIPv4TCP(clientIP, serverIP, 51422, 443, wrapTLSHandshake(0x01, chBody)),
		buildEthIPv4TCP(serverIP, clientIP, 443, 51422, wrapTLSHandshake(0x02, shBody)),
		buildEthIPv4TCP(serverIP, clientIP, 443, 51422, wrapTLSHandshake(0x0b, certBody)),
	}
	return WriteDemoPCAP(path, pkts)
}

func main() {
	listIfs := flag.Bool("list-interfaces", false, "List Npcap network capture interfaces")
	live := flag.String("live", "", "Npcap interface name to sniff passively")
	duration := flag.Int("duration", 15, "Live capture duration in seconds")
	pcapPath := flag.String("pcap", "", "Path to a .pcap capture file to analyze")
	genDemo := flag.String("gen-demo-pcap", "", "Generate a realistic TLS 1.2 RSA-1024 demo .pcap at this path")
	merge := flag.String("merge", "", "Optional existing CycloneDX CBOM JSON to merge TLS findings into")
	output := flag.String("output", "../cbom-tls.json", "Output CycloneDX 1.6 CBOM JSON path")
	dataYears := flag.Int("data-years", 10, "Confidentiality lifetime in years (HNDL scoring)")
	flag.Parse()

	if *genDemo != "" {
		if err := generateDemoPCAP(*genDemo); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating demo pcap: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated demo TLS 1.2 + RSA-1024 capture at %s\n", *genDemo)
		return
	}

	if *listIfs {
		if err := ListInterfaces(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	var findings []*TLSFinding
	var pktCount int
	var err error

	switch {
	case *live != "":
		findings, pktCount, err = CaptureLive(*live, time.Duration(*duration)*time.Second)
	case *pcapPath != "":
		findings, pktCount, err = ReadPCAP(*pcapPath)
	default:
		flag.Usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Capture/parse error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Processed %d packet(s), extracted %d TLS handshake flow(s):\n", pktCount, len(findings))
	for _, f := range findings {
		fmt.Printf("  %s -> %s  SNI=%q  Client=%s  Server=%s  Cipher=%s\n",
			f.ClientAddr, f.ServerAddr, f.SNI, f.ClientVersion, f.ServerVersion, f.ChosenCipher)
		for _, c := range f.Certificates {
			fmt.Printf("    Cert: CN=%s  Issuer=%s  Key=%s-%d  Sig=%s  NotAfter=%s\n",
				c.SubjectCN, c.IssuerCN, c.KeyAlgorithm, c.KeySize, c.SignatureAlgorithm, c.NotAfter)
		}
	}

	if err := mergeAndSaveCBOM(*merge, *output, findings, *dataYears); err != nil {
		fmt.Fprintf(os.Stderr, "CBOM error: %v\n", err)
		os.Exit(1)
	}
}
