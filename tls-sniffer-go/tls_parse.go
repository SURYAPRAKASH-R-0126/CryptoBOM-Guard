package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"strings"
)

// Common IANA TLS cipher suite IDs -> readable name
var cipherSuiteNames = map[uint16]string{
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

func cipherName(id uint16) string {
	if name, ok := cipherSuiteNames[id]; ok {
		return name
	}
	return fmt.Sprintf("TLS_UNKNOWN_0x%04X", id)
}

func tlsVersionName(ver uint16) string {
	switch ver {
	case 0x0300:
		return "SSLv3"
	case 0x0301:
		return "TLSv1.0"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04X", ver)
	}
}

// CertInfo summarizes one X.509 certificate extracted from a TLS Certificate handshake message.
type CertInfo struct {
	SubjectCN          string
	IssuerCN           string
	NotAfter           string
	KeyAlgorithm       string
	KeySize            int
	SignatureAlgorithm string
}

// TLSFinding captures the passive fingerprint of a single TLS flow (ClientHello / ServerHello / Certificate).
type TLSFinding struct {
	ClientAddr     string
	ServerAddr     string
	SNI            string
	ClientVersion  string
	OfferedCiphers []string
	ServerVersion  string
	ChosenCipher   string
	ChosenCipherID uint16
	Certificates   []CertInfo
}

// ParseTLSStream scans a reassembled TCP payload for TLS handshake records (0x16).
func ParseTLSStream(payload []byte, out *TLSFinding) bool {
	found := false
	pos := 0
	for pos+5 <= len(payload) {
		contentType := payload[pos]
		recordVer := binary.BigEndian.Uint16(payload[pos+1 : pos+3])
		recLen := int(binary.BigEndian.Uint16(payload[pos+3 : pos+5]))
		if contentType != 0x16 || recordVer < 0x0300 || recordVer > 0x0304 || pos+5+recLen > len(payload) {
			break
		}
		record := payload[pos+5 : pos+5+recLen]
		pos += 5 + recLen

		// A single TLS record can contain one or more handshake messages
		hpos := 0
		for hpos+4 <= len(record) {
			hsType := record[hpos]
			hsLen := int(record[hpos+1])<<16 | int(record[hpos+2])<<8 | int(record[hpos+3])
			if hpos+4+hsLen > len(record) {
				break
			}
			body := record[hpos+4 : hpos+4+hsLen]
			hpos += 4 + hsLen

			switch hsType {
			case 0x01: // ClientHello
				if parseClientHello(body, out) {
					found = true
				}
			case 0x02: // ServerHello
				if parseServerHello(body, out) {
					found = true
				}
			case 0x0b: // Certificate (TLS 1.2 unencrypted chain)
				if parseCertificateMsg(body, out) {
					found = true
				}
			}
		}
	}
	return found
}

func parseClientHello(b []byte, out *TLSFinding) bool {
	// version(2) + random(32) + session_id_len(1)
	if len(b) < 35 {
		return false
	}
	ver := binary.BigEndian.Uint16(b[0:2])
	out.ClientVersion = tlsVersionName(ver)

	pos := 34
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+2 > len(b) {
		return false
	}

	cipherLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+cipherLen > len(b) {
		return false
	}
	out.OfferedCiphers = nil
	for i := 0; i+1 < cipherLen; i += 2 {
		id := binary.BigEndian.Uint16(b[pos+i : pos+i+2])
		out.OfferedCiphers = append(out.OfferedCiphers, cipherName(id))
	}
	pos += cipherLen

	if pos+1 > len(b) {
		return true
	}
	compLen := int(b[pos])
	pos += 1 + compLen

	// Optional extensions
	if pos+2 > len(b) {
		return true
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(b) {
		end = len(b)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		ext := b[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000: // SNI (Server Name Indication)
			if len(ext) >= 5 && ext[2] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
				if 5+nameLen <= len(ext) {
					out.SNI = string(ext[5 : 5+nameLen])
				}
			}
		case 0x002b: // supported_versions (detect TLS 1.3 offer)
			if len(ext) >= 1 {
				listLen := int(ext[0])
				for i := 1; i+1 <= listLen && i+1 < len(ext); i += 2 {
					if binary.BigEndian.Uint16(ext[i:i+2]) == 0x0304 {
						out.ClientVersion = "TLSv1.3"
					}
				}
			}
		}
	}
	return true
}

func parseServerHello(b []byte, out *TLSFinding) bool {
	if len(b) < 38 {
		return false
	}
	ver := binary.BigEndian.Uint16(b[0:2])
	out.ServerVersion = tlsVersionName(ver)

	pos := 34
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+3 > len(b) {
		return false
	}
	cid := binary.BigEndian.Uint16(b[pos : pos+2])
	out.ChosenCipherID = cid
	out.ChosenCipher = cipherName(cid)
	pos += 3 // cipher_suite(2) + compression_method(1)

	// Check supported_versions extension (0x002b) for TLS 1.3
	if pos+2 <= len(b) {
		extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		if end > len(b) {
			end = len(b)
		}
		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(b[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > end {
				break
			}
			ext := b[pos : pos+extLen]
			pos += extLen
			if extType == 0x002b && len(ext) == 2 {
				out.ServerVersion = tlsVersionName(binary.BigEndian.Uint16(ext))
			}
		}
	}
	return true
}

func parseCertificateMsg(b []byte, out *TLSFinding) bool {
	if len(b) < 3 {
		return false
	}
	totalLen := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	pos := 3
	end := pos + totalLen
	if end > len(b) {
		end = len(b)
	}
	parsedAny := false
	for pos+3 <= end {
		certLen := int(b[pos])<<16 | int(b[pos+1])<<8 | int(b[pos+2])
		pos += 3
		if pos+certLen > end {
			break
		}
		der := b[pos : pos+certLen]
		pos += certLen

		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		alg, bits := certKeyInfo(cert)
		subject := cert.Subject.CommonName
		if subject == "" {
			subject = strings.Join(cert.Subject.Organization, ",")
		}
		issuer := cert.Issuer.CommonName
		if issuer == "" {
			issuer = strings.Join(cert.Issuer.Organization, ",")
		}
		out.Certificates = append(out.Certificates, CertInfo{
			SubjectCN:          subject,
			IssuerCN:           issuer,
			NotAfter:           cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
			KeyAlgorithm:       alg,
			KeySize:            bits,
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		})
		parsedAny = true
	}
	return parsedAny
}

func certKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}
