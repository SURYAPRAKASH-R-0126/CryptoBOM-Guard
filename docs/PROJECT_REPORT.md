# CryptoBOM-Guard: Final Project Report

**Automated Cryptographic Inventory and Crypto-Agility Engine**

- **Organization:** Infotact Solutions (Vol. IV — Project 2)
- **Domain:** Post-Quantum Readiness & Cryptographic Governance
- **Author:** `[Your Name]` · **Intern ID:** `[Your Intern ID]`
- **Guide / Reviewer:** `[Guide Name]`
- **Project Location:** `D:\Project-1\`
- **Standard Used:** CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)

---

## 1. Executive Summary (In Simple Words)

Modern apps protect passwords, payments, and messages using mathematical locks called **cryptography** (like RSA, ECC, AES, and SHA-256). However:
1. Older locks like **MD5, SHA-1, DES, and RC4** are already broken today.
2. Strong locks used widely today (**RSA and ECC**) will be broken by future **quantum computers**.
3. Attackers can record encrypted traffic *today* and unlock it *later* once quantum computers arrive — a threat called **Harvest Now, Decrypt Later (HNDL)**.

Most companies do not even know **which** of their codebases, compiled programs, Docker containers, or network servers still use weak locks.

**CryptoBOM-Guard** solves this automatically — just like a **health check-up and inventory scanner** for an organization's cryptography. It scans source code, binary files, Docker layers, and network traffic; creates one standardized **CycloneDX 1.6 CBOM** report; scores quantum risk; proposes ready-to-apply upgrade patches (including hybrid Post-Quantum Cryptography **`X25519+ML-KEM-768`**); blocks weak code in CI/CD; and shows everything on an interactive **React + D3.js dashboard**.

---

## 2. Everyday Analogy (Easy Way to Explain to Your Guide)

| Real-World Equivalent | CryptoBOM-Guard Component | What It Does |
| --- | --- | --- |
| **X-ray + Lab Scanner** | `scanner-rs` (Rust + Tree-sitter) | Reads code in 4 languages and inspects compiled binary bytes & Docker layers for hidden weak locks. |
| **Stethoscope (Listening)** | `tls-sniffer-go` (Go + Npcap) | Listens to TLS network handshakes to check which encryption & certificates servers actually use. |
| **Standard Medical Report** | `cbom-full.json` (CycloneDX 1.6) | Combines every finding into one universal, machine-readable JSON format. |
| **Form Checker** | `validate.py` | Strictly verifies that the generated report follows the official CycloneDX 1.6 schema rules. |
| **Priority / Triage Score** | Quantum Risk Scoring | Scores every issue from `0` to `100` (putting critical Tier-0 quantum risks at the top). |
| **Prescription & Patch** | `suggest.py` & `remediate.py` | Explains the exact fix and generates real Git patch diffs + a GitHub Pull Request description. |
| **Airport Security Gate** | `gate.py` & GitHub Actions | Automatically fails a build if blocked legacy algorithms (MD5, SHA-1, DES, RC4, TLS 1.0/1.1) are present. |
| **Doctor's Control Screen** | `dashboard-ui` (React + D3.js) | Interactive visual dashboard with a **Quantum Readiness Score** gauge and **dependency graph**. |

---

## 3. Problem Statement & Objectives

### Problem Statement
Enterprises run thousands of microservices written in multiple languages (**Python, Java, Go, C++**), packaged into **ELF binaries and Docker containers**, and communicating over **TLS**. Manually searching every file and server for weak algorithms (`MD5`, `SHA-1`, `DES`, `RC4`, `TLS 1.0/1.1`) and quantum-vulnerable algorithms (`RSA`, `ECC`, `DSA`) is slow, error-prone, and misses hidden dependencies.

### Project Objectives
1. **Automate discovery** across source code (4 languages), binaries, Docker container layers, and TLS traffic.
2. **Standardize inventory** using the official **CycloneDX 1.6 CBOM** JSON schema — including owners, Tier-0/1/2 criticality, and service-to-algorithm dependencies.
3. **Prioritize risk** using a transparent **Harvest-Now-Decrypt-Later (HNDL)** scoring model combining data retention years, algorithm weakness, key size (e.g., `RSA-1024`), and business tier.
4. **Enable crypto-agility** by generating real remediation patches (TLS 1.3 + hybrid `X25519+ML-KEM-768`), enforcing CI/CD policy gates, and tracking progress in an interactive dashboard.

---

## 4. Technology Stack & "Why We Used It"

| Layer | Technology | Why We Chose It |
| --- | --- | --- |
| **Source & Binary Scanner** | **Rust + Tree-sitter** | Tree-sitter parses real Abstract Syntax Trees (AST) for Python, Java, Go, and C++ with one unified library — far more accurate than plain text search. Rust compiles to fast, memory-safe native code ideal for scanning large repos and raw binary bytes. |
| **Passive TLS Fingerprinter** | **Go + Npcap (`wpcap.dll`)** | Go excels at binary packet decoding, networking, and standard X.509 parsing (`crypto/x509`). Calling Windows' installed Npcap (`wpcap.dll`) via Go's `syscall` works cleanly without needing MinGW/`cgo`. |
| **CBOM Standard & Validator** | **CycloneDX 1.6 + `cyclonedx-python-lib`** | Official, vendor-neutral standard accepted by security auditors and CISO tooling. `JsonStrictValidator` proves our JSON obeys every rule of the v1.6 schema. |
| **Dashboard UI & Graph** | **React 18 + Vite 6 + D3.js v7** | React manages interactive UI state (filters, search, remediation tracker). D3.js renders the **Quantum Readiness Score** gauge and physics-based **dependency graph** connecting services to algorithms. |
| **Automation & CI/CD** | **PowerShell, Python, Git & GitHub Actions** | `run_all.ps1` runs the entire 7-step pipeline in one command; `remediate.py` produces `.patch` files and GitHub PRs; `gate.py` enforces policy in GitHub Actions. |

---

## 5. System Architecture

```text
  Source Code (Python, Java, Go, C++)
  ELF Binaries (.bin) & Docker Layers (.tar)
                  │
                  ▼
      scanner-rs (Rust + Tree-sitter) ──────┐
                                            ├──► cbom-full.json (CycloneDX 1.6)
      tls-sniffer-go (Go + Npcap / PCAP) ───┘          │
                  ▲                                    ├──► validate.py   (Schema validation)
                  │                                    ├──► suggest.py    (REMEDIATION.md)
       Live TLS / .pcap captures                       ├──► remediate.py  (Patches & GitHub PR bot)
                                                       ├──► gate.py       (CI/CD policy gate)
                                                       └──► dashboard-ui  (React + D3.js dashboard)
```

### Folder Organization (`D:\Project-1\`)
- `scanner-rs\` — Rust + Tree-sitter multi-language AST, binary, and Docker `.tar` layer scanner
- `tls-sniffer-go\` — Go + Npcap passive TLS fingerprinter (`ClientHello`, `ServerHello`, X.509 certs)
- `dashboard-ui\` — React + D3.js Crypto-Agility Dashboard (`src/components/DependencyGraph.jsx`, `ReadinessGauge.jsx`)
- `samples\` — Multi-language mock microservice repo (`payment-service`, `auth-service`, `legacy-agent`, `network/legacy_tls12.pcap`, `owners.json`)
- `remediations\` — Auto-generated `.patch` files, combined `all-fixes.patch`, and `PR_BODY.md`
- `.github\workflows\cryptobom-guard.yml` — Automated CI/CD pipeline workflow
- `run_all.ps1` — Single-command orchestrator for the full 7-step pipeline
- `scan.py`, `tls_scan.py`, `validate.py`, `gate.py`, `suggest.py`, `remediate.py`, `dashboard.py`, `cryptobom.py` — Supporting Python tools & active TLS prober

---

## 6. Module-by-Module Explanation

### Module 1: Multi-Language AST Scanner (`scanner-rs/src/ast_scan.rs`)
- Instead of searching raw text (which can get fooled by comments), **Tree-sitter** turns each file into a syntax tree and inspects real function calls and constants.
- Supports **4 languages**:
  - **Python:** `hashlib.md5`, `hashlib.sha1`, `hashlib.new("sha1")`, import aliases (`from hashlib import md5 as legacy_md5`), `DES`, `RC4`, `AES.MODE_ECB`, `RSA.generate(size)`, `ECC.generate`, `ssl.PROTOCOL_TLSv1_1`.
  - **Java:** `Cipher.getInstance("DES")`, `AES/ECB/PKCS5Padding`, `MessageDigest.getInstance("MD5")`, `KeyPairGenerator.getInstance("RSA")` + `.initialize(1024)` (extracts exact key size!).
  - **Go:** `md5.New`, `sha1.New`, `rc4.NewCipher`, `rsa.GenerateKey(rand.Reader, 1024)`, `tls.VersionTLS10`.
  - **C/C++:** OpenSSL `MD5_Init`, `DES_ecb_encrypt`, `RC4_set_key`, `RSA_generate_key(1024, ...)`.

### Module 2: Binary & Docker Layer Signature Scanner (`scanner-rs/src/binary.rs`)
- Inspects raw ELF binaries (`.bin`, `.so`, `.elf`) and **`.tar` Docker container layers** using sliding byte-window matching (`windows()`).
- Detects **cryptographic fingerprints** even without source code:
  - **AES S-box** lookup table bytes (`63 7c 77 7b f2 6b 6f c5 ...`)
  - **RSA OID** (`1.2.840.113549.1.1.1` → `2a 86 48 86 f7 0d 01 01 01`)
  - **ECC OID** (`1.2.840.10045.2.1` → `2a 86 48 ce 3d 02 01`)
  - **OpenSSL legacy symbols** (`MD5_Init`, `DES_ecb_encrypt`, `RC4_set_key`, `TLSv1_method`, `SSLv3_method`, etc.)

### Module 3: Passive TLS Fingerprinter (`tls-sniffer-go/`)
- Decodes Ethernet/IPv4/IPv6/TCP packets from `.pcap` files (`pcap.go`) or live Windows **Npcap (`wpcap.dll`)** interfaces (`live_windows.go`).
- Parses **TLS handshakes** (`tls_parse.go`):
  - **`ClientHello`:** offered cipher suites, Server Name Indication (**SNI**), TLS 1.3 `supported_versions`.
  - **`ServerHello`:** negotiated protocol version & chosen cipher suite ID mapped to IANA names.
  - **`Certificate` (TLS 1.2):** decodes real DER-encoded X.509 certificates with Go's `crypto/x509` to extract CN, Issuer, expiry, key algorithm, exact **key length**, and signature algorithm.
- Also provides `tls_scan.py` for **active** endpoint probing when TLS 1.3 hides certificates from passive sniffing.

### Module 4: CycloneDX 1.6 CBOM & Quantum Risk Scoring (`scanner-rs/src/cbom.rs`, `tls-sniffer-go/cbom.go`)
- Merges Rust static/binary findings and Go TLS findings into **one** official **CycloneDX 1.6** file (`cbom-full.json`).
- Records service **owners** and **Tier-0 / Tier-1 / Tier-2** criticality from `samples/microservices/owners.json`, plus CycloneDX **`dependencies`** linking every service to the algorithms it uses.
- **Risk Scoring Formula (0–100):**
  - Base score reflects classical weakness (e.g., MD5/SHA-1 = `60`, DES = `70`, RC4 = `75`, RSA/ECC = `70`).
  - **HNDL Quantum Boost:** `+20` when data must stay secret for `>= 5` years (`DATA_YEARS = 10`).
  - **Weak Key-Size Penalty:** `+15` when key size `< 2048` bits (e.g., `RSA-1024`).
  - **Tier-0 Criticality Boost:** `+5` for mission-critical services (`payment-service`, `auth-service`).
  - Capped at `100` (`CRITICAL`).

### Module 5: Auto-Remediation Bot (`remediate.py`)
- Generates real unified Git diff **`.patch` files** in `remediations\` (dry-run by default so source files stay safe) plus a ready-to-use `PR_BODY.md`.
- Example Nginx TLS fix generated automatically:
  - `ssl_protocols TLSv1 TLSv1.1 TLSv1.2;` → `ssl_protocols TLSv1.3;`
  - `ssl_ciphers ...:DES-CBC3-SHA;` → strong TLS 1.3 AEAD suites only
  - `ssl_ecdh_curve prime256v1;` → **`ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`** (hybrid PQC key exchange!)
- Verified cleanly with `git apply --check remediations/all-fixes.patch` (**exit code `0`**).
- Includes `--open-pr` to create a real GitHub Pull Request via REST API once `GITHUB_TOKEN` and `--repo` are set.

### Module 6: CI/CD Policy Gate (`gate.py` & `.github/workflows/cryptobom-guard.yml`)
- Fails the build (exit code **`1`**) whenever blocked legacy algorithms/protocols (`MD5`, `SHA-1`, `DES`, `3DES`, `Blowfish`, `RC4`, `AES-ECB`, `SSLv2/3`, `TLS 1.0/1.1`) appear in the CBOM.
- Supports optional `--max-risk <N>` and `--fail-on-quantum` flags.
- Wired into a complete GitHub Actions workflow that builds Rust, Go, Node, validates CycloneDX 1.6, uploads reports/patches as artifacts, and enforces the gate.

### Module 7: React + D3.js Crypto-Agility Dashboard (`dashboard-ui/`)
- **Quantum Readiness Score Gauge (`0–100`):** D3.js arc gauge updating live as findings are marked `Remediated`.
- **Interactive D3.js Dependency Graph:** Force-directed graph with zoom/pan, drag-to-explore, auto-framed viewport (all 45 nodes visible immediately!), red rings on **Tier-0** services, dashed borders on quantum-vulnerable assets, green nodes when remediated, and click-to-inspect details.
- **Services & Tier-0 Ownership Panel:** Summarizes every service, owner email, asset count, quantum count, and average risk.
- **Findings & Remediation Tracker:** Search box, filter pills (`All`, `Tier-0`, `Quantum Risk`, `Rust AST`, `Binary / Docker`, `Go TLS`), and status dropdowns (`Open` / `In Progress` / `Remediated`) saved in `localStorage`.

---

## 7. Verified Test Results

All tests were executed locally on `D:\Project-1\` via `powershell -ExecutionPolicy Bypass -File .\run_all.ps1`:

| Check | Result |
| --- | --- |
| **Rust + Tree-sitter scan** (`samples/`) | Scanned **8 files** across **4 services** → **37 cryptographic assets** (Python, Java, Go, C++, ELF binary, Docker `.tar` layer) |
| **Key-size extraction** | Caught `DES [56-bit]`, `RSA [1024-bit]` (Java, Go, C++), `RSA [2048-bit]` (Python) |
| **Binary & Docker layer signatures** | Caught **7 signatures each** in `libcrypto_mock.bin` and `layer_mock.tar!/usr/lib/libcrypto_mock.so` (AES S-box, RSA OID, ECC OID, OpenSSL symbols) |
| **Go Passive TLS (`legacy_tls12.pcap`)** | Extracted `SNI="payment.internal"`, `TLSv1.2`, `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, real DER cert **`Key=RSA-1024`** (`CN=payment.internal`) |
| **Live Npcap check** (`--list-interfaces`) | Successfully loaded `C:\Windows\System32\Npcap\wpcap.dll` and listed `\Device\NPF_Loopback` |
| **Merged CBOM (`cbom-full.json`)** | **45 total components** (5 service nodes + **40 cryptographic assets**) |
| **Strict CycloneDX 1.6 Validation** | `validate.py cbom-full.json` → **`CBOM is valid (CycloneDX 1.6)`** (exit `0`) |
| **Auto-Remediation Bot (`remediate.py`)** | Generated **6 `.patch` files**, `all-fixes.patch`, `PR_BODY.md`; **`git apply --check` exit `0`** |
| **CI/CD Policy Gate (`gate.py`)** | Blocked **26 legacy policy violations** → **`BUILD FAILED`** (exit `1` as expected) |
| **React + D3.js Dashboard (`dashboard-ui`)** | Production build succeeded (`dist/`, `2.65s`); live check: **`12/100` baseline** (`40` assets, `11` open quantum, `12` Tier-0 open), updates to **`15/100`** when 1 Tier-0 `RSA-1024` is marked `Remediated`; **45/45 graph nodes framed**, `0` console errors |

### Recommended Screenshots to Include in Your Submitted PDF/Word Report
1. Terminal output of `powershell -ExecutionPolicy Bypass -File .\run_all.ps1` showing Rust scan, Go TLS scan, `CBOM is valid`, and `BUILD FAILED: 26 policy violation(s)`.
2. Full React + D3.js dashboard (`http://127.0.0.1:5173/`) showing the **Quantum Readiness Score** gauge, KPI cards, and all 5 clusters in the dependency graph.
3. Clicking a **Tier-0** node (`auth-service` or `payment-service`) in the graph + filtered `Go TLS` table view.
4. Generated patch diff (`remediations/microservices__payment-service__nginx-tls.conf.patch`) showing `X25519MLKEM768`.

---

## 8. Honest Engineering Notes & Limitations

Being honest about real-world cryptographic limits makes the project stronger:
1. **TLS 1.3 passive sniffing:** TLS 1.3 encrypts the `Certificate` message during the handshake, so passive packet capture cannot read certificates without session secrets. We handle this by using TLS 1.2 for the passive `.pcap` demo and providing `tls_scan.py` for active endpoint inspection.
2. **Hybrid PQC vs. certificates:** Upgrading `ssl_ecdh_curve` to `X25519MLKEM768` protects **key exchange** against HNDL attacks, but does **not** automatically replace legacy `RSA-1024` / `ECDSA` certificates (those must be replaced separately as CA support for ML-DSA matures).
3. **"100% detection" scope:** High/100% detection applies strictly to our defined test suite (`samples/`). Real-world heavily stripped, packed, or obfuscated binaries can evade static byte signatures.
4. **Demo data note:** `libcrypto_mock.bin` and `legacy_tls12.pcap` are realistic test fixtures generated locally so the full pipeline runs reproducibly offline.

---

## 9. Future Scope
- **PR diff-only policy gate:** Block only *newly introduced* weak crypto in pull requests rather than legacy baseline debt.
- **Full compiled-binary corpus:** Test against real OpenSSL-linked ELF binaries and full `docker save` multi-layer images.
- **Live TLS 1.3 hybrid lab:** Run OpenSSL 3.5+ / nginx with live `X25519+ML-KEM-768` negotiation.
- **Live GitHub Actions & PR Bot demo:** Push `D:\Project-1` to GitHub to show automated PR creation and failing/passing status checks.

---

## 10. Easy Viva / Guide Q&A (Cheat Sheet)

**Q1: What is a CBOM in one sentence?**
> A CBOM (Cryptographic Bill of Materials) is a standardized list — like an ingredient label — showing every encryption algorithm, protocol, key size, certificate, and owner inside your software and network.

**Q2: Why did you use CycloneDX 1.6?**
> It is an official industry standard with built-in fields for cryptographic assets (`algorithm`, `protocol`, `certificate`), NIST quantum security levels, and service dependencies — and we strictly validate every file we produce with `JsonStrictValidator`.

**Q3: Why Rust + Tree-sitter instead of just searching text with regex/grep?**
> Text search gets fooled by comments, strings, or variable renames (like `from hashlib import md5 as legacy_md5`). Tree-sitter builds a real syntax tree for Python, Java, Go, and C++, and Rust makes scanning code and binary bytes very fast and memory-safe.

**Q4: How can your scanner find cryptography inside compiled binaries with no source code?**
> It slides a byte window across binary files and `.tar` Docker layers looking for known mathematical constants (like the AES S-box), DER-encoded OIDs (RSA and ECC), and OpenSSL legacy symbol names (`MD5_Init`, `DES_ecb_encrypt`).

**Q5: What is "Harvest Now, Decrypt Later" (HNDL)?**
> Attackers can steal encrypted data today and save it until future quantum computers are strong enough to break RSA/ECC and read it later. That is why we add `+20` to the risk score when data must stay secret for 5+ years.

**Q6: Does switching to `X25519+ML-KEM-768` fix `RSA-1024` certificates too?**
> No! Hybrid `X25519+ML-KEM-768` protects *key exchange* (confidentiality of traffic). An `RSA-1024` certificate handles *identity/signatures* and must be replaced separately (minimum RSA-2048/3072 today, and ML-DSA when CA support matures).

**Q7: Can passive sniffing read certificates in TLS 1.3?**
> No — TLS 1.3 encrypts the `Certificate` message during the handshake. That is why we demonstrate passive certificate extraction on TLS 1.2 (`legacy_tls12.pcap`) and also include an active TLS scanner (`tls_scan.py`).

**Q8: Is detection 100% in the real world?**
> It achieves 100% detection across our defined multi-language, binary, Docker-layer, and TLS test suite (`samples/`). In real production environments, heavily obfuscated or stripped binaries can evade static signatures, so continuous defense combines static, binary, and network checks.

**Q9: Why does the React dashboard show a score of `12/100`?**
> Because our test suite intentionally contains many weak and Tier-0 quantum-vulnerable algorithms (MD5, DES, RC4, RSA-1024, 3DES). Marking items `Remediated` recalculates the **Quantum Readiness Score** live — for example, fixing one Tier-0 `RSA-1024` raises it from `12` to `15`.

**Q10: How does this help a real company's CI/CD pipeline?**
> Every pull request runs `run_all.ps1` / GitHub Actions: it scans code and containers, validates the CBOM, generates ready-to-apply upgrade patches, publishes the dashboard, and fails the build (`gate.py`, exit code `1`) if developers introduce blocked weak crypto.
