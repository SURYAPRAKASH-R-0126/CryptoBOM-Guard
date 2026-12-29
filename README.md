# CryptoBOM-Guard

**Automated Cryptographic Inventory & Crypto-Agility Engine** (Infotact Solutions — Vol. IV, Project 2).

## Architecture

```text
Source Code (Python, Java, Go, C++) + ELF Binaries + Docker .tar Layers
        │
        ▼
  scanner-rs (Rust + Tree-sitter) ────┐
                                      ├──► cbom-full.json (CycloneDX 1.6)
  tls-sniffer-go (Go + Npcap/PCAP) ───┘         │
        ▲                                       ├──► validate.py   (Strict CycloneDX 1.6 schema)
        │                                       ├──► suggest.py    (Markdown remediation report)
Live TLS / .pcap captures                       ├──► remediate.py  (Hybrid X25519+ML-KEM-768 patches & PR bot)
                                                ├──► gate.py       (CI/CD policy gate)
                                                └──► dashboard-ui  (React + D3.js dependency graph)
```

## Quick Start (One Command)

```powershell
cd D:\Project-1
powershell -ExecutionPolicy Bypass -File .\run_all.ps1
```

To inspect the interactive **React + D3.js Crypto-Agility Dashboard**:

```powershell
cd D:\Project-1\dashboard-ui
npm run dev
```

To sniff live network traffic with Npcap (run in an Administrator PowerShell):

```powershell
cd D:\Project-1\tls-sniffer-go
.\tls-sniffer.exe --list-interfaces
.\tls-sniffer.exe --live "\Device\NPF_Loopback" --duration 15 --merge ..\cbom-rust.json --output ..\cbom-full.json
```

To open a live GitHub Pull Request or GitLab Merge Request with the generated hybrid PQC patches:

```powershell
# GitHub Pull Request
$env:GITHUB_TOKEN = "<your-token>"
python remediate.py --cbom cbom-full.json --target samples --open-pr --repo "<owner>/<repo>"

# GitLab Merge Request
$env:GITLAB_TOKEN = "<your-token>"
python remediate.py --cbom cbom-full.json --target samples --open-mr --gitlab-project "<group>/<project>"
```

To deploy scheduled scanning & the dashboard in **Kubernetes** (after building & pushing `Dockerfile`):

```powershell
kubectl apply -f k8s/
```

## Project 2 Requirement Coverage

| Infotact Project 2 Requirement | Implementation |
| --- | --- |
| Multi-Layer AST Scanner (**Rust + Tree-sitter**: Py, Java, Go, C++) | `scanner-rs/src/ast_scan.rs` |
| Binary & Docker Layer Signature Engine (AES S-box, RSA/ECC OIDs, OpenSSL + Go ELF symbols) | `scanner-rs/src/binary.rs`, `samples/real-binary/` |
| Passive TLS Fingerprinter (**Go + Npcap / `wpcap.dll`** & PCAP) | `tls-sniffer-go/` (`tls_parse.go`, `pcap.go`, `live_windows.go`) |
| CycloneDX 1.6 CBOM Generator (assets, owners, Tier-0/1/2, `dependencies`) | `scanner-rs/src/cbom.rs`, `tls-sniffer-go/cbom.go` |
| Strict CycloneDX 1.6 Schema Validation | `validate.py` |
| Quantum Risk Scoring (HNDL retention sensitivity + key size penalty) | `scanner-rs/src/cbom.rs`, `tls-sniffer-go/cbom.go` |
| Auto-Remediation Bot (`.patch` diffs + hybrid `X25519+ML-KEM-768` + **GitHub PR & GitLab MR API**) | `remediate.py`, `remediations/` |
| CI/CD Policy Gate (CLI + GitHub Actions workflow + **nightly cron**) | `gate.py`, `.github/workflows/cryptobom-guard.yml` |
| Container & **Kubernetes** Deployment (multi-stage `Dockerfile`, `CronJob`, Dashboard `Deployment`) | `Dockerfile`, `k8s/` |
| Crypto-Agility Dashboard (**React + D3.js**: graph, Tier-0, Quantum Readiness Score) | `dashboard-ui/` |

## Honest Engineering Notes

- **TLS 1.3 passive sniffing:** TLS 1.3 encrypts the `Certificate` message during the handshake, so passive packet capture cannot read certificates without session secrets. Use `samples/network/legacy_tls12.pcap` or TLS 1.2 for passive cert demos, and `tls_scan.py` for active endpoint inspection.
- **Hybrid PQC vs. certificates:** Enabling `X25519+ML-KEM-768` upgrades *key exchange* only. Legacy `RSA-1024` / `ECDSA` certificates must be replaced separately as CA support for ML-DSA matures.
- **Detection scope:** Claims of "100% detection" apply strictly to the defined test suite (`samples/`). Heavily stripped or obfuscated binaries can evade static byte signatures.
