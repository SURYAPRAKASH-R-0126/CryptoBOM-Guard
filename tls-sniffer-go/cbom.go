package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type AlgorithmProperties struct {
	Primitive                string `json:"primitive"`
	NistQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type ProtocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
}

type Occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Component struct {
	Type             string            `json:"type"`
	BomRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Properties       []Property        `json:"properties,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Tools struct {
	Components []ToolComponent `json:"components"`
}

type Metadata struct {
	Timestamp string `json:"timestamp"`
	Tools     Tools  `json:"tools"`
}

type CBOM struct {
	BomFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

func severity(score int) string {
	switch {
	case score >= 85:
		return "CRITICAL"
	case score >= 70:
		return "HIGH"
	case score >= 50:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func intPtr(v int) *int { return &v }

func tlsFindingsToCBOM(findings []*TLSFinding, dataYears int) ([]Component, []Dependency) {
	var components []Component
	var deps []Dependency

	for _, f := range findings {
		target := f.SNI
		if target == "" {
			target = f.ServerAddr
		}
		if target == "" {
			target = "unknown-tls-endpoint"
		}
		svcRef := "service://tls-" + target
		var depRefs []string

		components = append(components, Component{
			Type:   "application",
			BomRef: svcRef,
			Name:   "tls:" + target,
			Properties: []Property{
				{Name: "cryptobom:owner", Value: "network-security@example.local"},
				{Name: "cryptobom:tier", Value: "Tier-0"},
				{Name: "cryptobom:source", Value: "go-libpcap"},
			},
		})

		// 1. Negotiated TLS Protocol
		if f.ServerVersion != "" {
			verClean := strings.TrimPrefix(f.ServerVersion, "TLSv")
			verClean = strings.TrimPrefix(verClean, "SSLv")
			legacy := f.ServerVersion == "SSLv3" || f.ServerVersion == "TLSv1.0" || f.ServerVersion == "TLSv1.1"
			score := 20
			note := fmt.Sprintf("Negotiated %s (passive capture; TLS 1.3 encrypts certificate chain)", f.ServerVersion)
			if legacy {
				score = 80
				note = fmt.Sprintf("Deprecated protocol %s negotiated on the wire", f.ServerVersion)
			} else if f.ServerVersion == "TLSv1.2" {
				score = 45
				note = "TLS 1.2 negotiated (certificates visible passively); migrate to TLS 1.3 + hybrid PQC"
			}
			ref := fmt.Sprintf("pcap://%s/protocol/%s", target, strings.ToLower(f.ServerVersion))
			depRefs = append(depRefs, ref)
			components = append(components, Component{
				Type:   "cryptographic-asset",
				BomRef: ref,
				Name:   strings.ToLower(f.ServerVersion),
				Properties: []Property{
					{Name: "cryptobom:riskScore", Value: fmt.Sprintf("%d", score)},
					{Name: "cryptobom:severity", Value: severity(score)},
					{Name: "cryptobom:quantumVulnerable", Value: "false"},
					{Name: "cryptobom:dataYears", Value: fmt.Sprintf("%d", dataYears)},
					{Name: "cryptobom:source", Value: "go-libpcap"},
					{Name: "cryptobom:language", Value: "network-tls"},
					{Name: "cryptobom:service", Value: "tls:" + target},
					{Name: "cryptobom:tier", Value: "Tier-0"},
					{Name: "cryptobom:note", Value: note},
				},
				CryptoProperties: &CryptoProperties{
					AssetType:          "protocol",
					ProtocolProperties: &ProtocolProperties{Type: "tls", Version: verClean},
				},
				Evidence: &Evidence{Occurrences: []Occurrence{{Location: f.ServerAddr, Line: 0}}},
			})
		}

		// 2. Negotiated Cipher Suite
		if f.ChosenCipher != "" {
			upper := strings.ToUpper(f.ChosenCipher)
			weakLegacy := strings.Contains(upper, "RC4") || strings.Contains(upper, "DES") || strings.Contains(upper, "3DES") || strings.Contains(upper, "MD5") || strings.Contains(upper, "NULL")
			qVuln := strings.Contains(upper, "RSA") || strings.Contains(upper, "ECDHE") || strings.Contains(upper, "DHE") || f.ServerVersion == "TLSv1.3"
			score := 30
			if weakLegacy {
				score = 85
			} else if qVuln {
				score = 70
				if dataYears >= 5 {
					score += 20
				}
			}
			note := fmt.Sprintf("Negotiated cipher suite %s (0x%04X)", f.ChosenCipher, f.ChosenCipherID)
			if weakLegacy {
				note += " — broken/deprecated symmetric cipher"
			} else if qVuln {
				note += " — classical key exchange vulnerable to HNDL"
			}
			ref := fmt.Sprintf("pcap://%s/cipher/%s", target, strings.ToLower(f.ChosenCipher))
			depRefs = append(depRefs, ref)
			var pqLvl *int
			if qVuln {
				pqLvl = intPtr(0)
			}
			components = append(components, Component{
				Type:   "cryptographic-asset",
				BomRef: ref,
				Name:   strings.ToLower(f.ChosenCipher),
				Properties: []Property{
					{Name: "cryptobom:riskScore", Value: fmt.Sprintf("%d", score)},
					{Name: "cryptobom:severity", Value: severity(score)},
					{Name: "cryptobom:quantumVulnerable", Value: fmt.Sprintf("%t", qVuln)},
					{Name: "cryptobom:dataYears", Value: fmt.Sprintf("%d", dataYears)},
					{Name: "cryptobom:source", Value: "go-libpcap"},
					{Name: "cryptobom:language", Value: "network-tls"},
					{Name: "cryptobom:service", Value: "tls:" + target},
					{Name: "cryptobom:tier", Value: "Tier-0"},
					{Name: "cryptobom:note", Value: note},
				},
				CryptoProperties: &CryptoProperties{
					AssetType:           "algorithm",
					AlgorithmProperties: &AlgorithmProperties{Primitive: "other", NistQuantumSecurityLevel: pqLvl},
				},
				Evidence: &Evidence{Occurrences: []Occurrence{{Location: f.ServerAddr, Line: 0}}},
			})
		}

		// 3. X.509 Certificates observed in TLS 1.2 Certificate handshake
		for idx, cert := range f.Certificates {
			qVuln := cert.KeyAlgorithm == "RSA" || cert.KeyAlgorithm == "ECDSA"
			score := 65
			if qVuln && dataYears >= 5 {
				score = 90
			}
			if cert.KeyAlgorithm == "RSA" && cert.KeySize > 0 && cert.KeySize < 2048 {
				score = 98
			}
			if strings.Contains(strings.ToUpper(cert.SignatureAlgorithm), "SHA1") {
				score = 99
			}
			ref := fmt.Sprintf("pcap://%s/cert/%d", target, idx)
			depRefs = append(depRefs, ref)
			props := []Property{
				{Name: "cryptobom:riskScore", Value: fmt.Sprintf("%d", score)},
				{Name: "cryptobom:severity", Value: severity(score)},
				{Name: "cryptobom:quantumVulnerable", Value: fmt.Sprintf("%t", qVuln)},
				{Name: "cryptobom:dataYears", Value: fmt.Sprintf("%d", dataYears)},
				{Name: "cryptobom:source", Value: "go-libpcap"},
				{Name: "cryptobom:language", Value: "x509-cert"},
				{Name: "cryptobom:service", Value: "tls:" + target},
				{Name: "cryptobom:tier", Value: "Tier-0"},
				{Name: "cryptobom:note", Value: fmt.Sprintf("Cert CN=%s, Issuer=%s, %s-%d, sig=%s, expires=%s", cert.SubjectCN, cert.IssuerCN, cert.KeyAlgorithm, cert.KeySize, cert.SignatureAlgorithm, cert.NotAfter)},
			}
			if cert.KeySize > 0 {
				props = append(props, Property{Name: "cryptobom:keySize", Value: fmt.Sprintf("%d", cert.KeySize)})
			}
			components = append(components, Component{
				Type:             "cryptographic-asset",
				BomRef:           ref,
				Name:             fmt.Sprintf("x509-%s-%d", strings.ToLower(cert.KeyAlgorithm), cert.KeySize),
				Properties:       props,
				CryptoProperties: &CryptoProperties{AssetType: "certificate"},
				Evidence:         &Evidence{Occurrences: []Occurrence{{Location: f.ServerAddr, Line: idx}}},
			})
		}

		deps = append(deps, Dependency{Ref: svcRef, DependsOn: depRefs})
	}
	return components, deps
}

func mergeAndSaveCBOM(mergePath, outputPath string, findings []*TLSFinding, dataYears int) error {
	tlsComps, tlsDeps := tlsFindingsToCBOM(findings, dataYears)

	bom := CBOM{
		BomFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: Metadata{
			Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
			Tools: Tools{
				Components: []ToolComponent{
					{Type: "application", Name: "CryptoBOM-Guard (Go TLS Fingerprinter)", Version: "0.3.0"},
				},
			},
		},
	}

	if mergePath != "" {
		raw, err := os.ReadFile(mergePath)
		if err != nil {
			return fmt.Errorf("read base CBOM %s: %w", mergePath, err)
		}
		if err := json.Unmarshal(raw, &bom); err != nil {
			return fmt.Errorf("parse base CBOM %s: %w", mergePath, err)
		}
		bom.Version++
		bom.Metadata.Timestamp = time.Now().UTC().Format("2006-01-02T15:04:05Z")
		// Remove prior pcap:// entries so re-running is idempotent
		var kept []Component
		for _, c := range bom.Components {
			if !strings.HasPrefix(c.BomRef, "pcap://") && !strings.HasPrefix(c.BomRef, "service://tls-") {
				kept = append(kept, c)
			}
		}
		var keptDeps []Dependency
		for _, d := range bom.Dependencies {
			if !strings.HasPrefix(d.Ref, "service://tls-") {
				keptDeps = append(keptDeps, d)
			}
		}
		bom.Components = kept
		bom.Dependencies = keptDeps
	}

	bom.Components = append(bom.Components, tlsComps...)
	bom.Dependencies = append(bom.Dependencies, tlsDeps...)

	out, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, out, 0644); err != nil {
		return err
	}
	fmt.Printf("Saved merged CycloneDX 1.6 CBOM (%d total components, %d TLS assets) to %s\n",
		len(bom.Components), len(tlsComps), outputPath)
	return nil
}
