import argparse
import ast
import datetime
import json
import pathlib
import sys

# Mapping of canonical call targets -> (algorithm_name, cyclonedx_primitive, quantum_vulnerable, base_score, notes)
WEAK_CALLS = {
    "hashlib.md5": ("md5", "hash", False, 60, "Broken collision-resistant hash"),
    "hashlib.sha1": ("sha1", "hash", False, 60, "Deprecated collision-prone hash"),
    "DES.new": ("des", "block-cipher", False, 70, "56-bit key; brute-forceable"),
    "Crypto.Cipher.DES.new": ("des", "block-cipher", False, 70, "56-bit key; brute-forceable"),
    "DES3.new": ("3des", "block-cipher", False, 55, "Legacy 64-bit block cipher (Sweet32)"),
    "Crypto.Cipher.DES3.new": ("3des", "block-cipher", False, 55, "Legacy 64-bit block cipher (Sweet32)"),
    "Blowfish.new": ("blowfish", "block-cipher", False, 55, "Legacy 64-bit block cipher (Sweet32)"),
    "Crypto.Cipher.Blowfish.new": ("blowfish", "block-cipher", False, 55, "Legacy 64-bit block cipher (Sweet32)"),
    "ARC4.new": ("rc4", "stream-cipher", False, 75, "Broken stream cipher with severe biases"),
    "Crypto.Cipher.ARC4.new": ("rc4", "stream-cipher", False, 75, "Broken stream cipher with severe biases"),
    "RC4.new": ("rc4", "stream-cipher", False, 75, "Broken stream cipher with severe biases"),
    "RSA.generate": ("rsa", "pke", True, 70, "Vulnerable to Shor's algorithm"),
    "Crypto.PublicKey.RSA.generate": ("rsa", "pke", True, 70, "Vulnerable to Shor's algorithm"),
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("rsa", "pke", True, 70, "Vulnerable to Shor's algorithm"),
    "rsa.generate_private_key": ("rsa", "pke", True, 70, "Vulnerable to Shor's algorithm"),
    "ECC.generate": ("ecc", "unknown", True, 70, "Vulnerable to Shor's algorithm"),
    "Crypto.PublicKey.ECC.generate": ("ecc", "unknown", True, 70, "Vulnerable to Shor's algorithm"),
    "ec.generate_private_key": ("ecc", "unknown", True, 70, "Vulnerable to Shor's algorithm"),
    "DSA.generate": ("dsa", "signature", True, 75, "Deprecated and vulnerable to Shor's algorithm"),
    "Crypto.PublicKey.DSA.generate": ("dsa", "signature", True, 75, "Deprecated and vulnerable to Shor's algorithm"),
}

WEAK_HASHLIB_NEW = {
    "md5": ("md5", "hash", False, 60, "Broken collision-resistant hash (via hashlib.new)"),
    "sha1": ("sha1", "hash", False, 60, "Deprecated collision-prone hash (via hashlib.new)"),
}

WEAK_PROTOCOLS = {
    "ssl.PROTOCOL_SSLv2": ("sslv2", "SSLv2 is critically broken"),
    "ssl.PROTOCOL_SSLv3": ("sslv3", "SSLv3 is vulnerable to POODLE"),
    "ssl.PROTOCOL_TLSv1": ("tlsv1.0", "TLS 1.0 is deprecated (RFC 8996)"),
    "ssl.PROTOCOL_TLSv1_1": ("tlsv1.1", "TLS 1.1 is deprecated (RFC 8996)"),
    "ssl.PROTOCOL_SSLv23": ("sslv23-auto", "Ambiguous legacy SSL/TLS selector; prefer TLSContext(PROTOCOL_TLS_CLIENT)"),
}

DATA_YEARS = 10  # How many years encrypted data must remain confidential


def compute_risk_score(base_score: int, quantum_vulnerable: bool, data_years: int) -> int:
    """Compute a 0-100 risk score reflecting both classical weakness and HNDL exposure."""
    if quantum_vulnerable:
        # Harvest-Now-Decrypt-Later boost when long-lived confidentiality matters
        boost = 20 if data_years >= 5 else (10 if data_years >= 2 else 0)
        return min(100, base_score + boost)
    return min(100, base_score)


def risk_severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 50:
        return "MEDIUM"
    return "LOW"


def collect_imports(tree: ast.AST) -> dict[str, str]:
    """Map local alias names to their full imported symbol names."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.asname:
                    aliases[local] = alias.name
                else:
                    aliases[local] = local
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
    return aliases


def resolve_symbol(expr: ast.AST, aliases: dict[str, str]) -> str | None:
    """Resolve an AST Call.func or Attribute chain using the file's import table."""
    try:
        raw = ast.unparse(expr)
    except Exception:
        return None
    parts = raw.split(".")
    if parts[0] in aliases:
        resolved = aliases[parts[0]]
        if len(parts) > 1:
            return ".".join([resolved, *parts[1:]])
        return resolved
    return raw


def make_algorithm_component(
    location: str,
    line: int,
    name: str,
    kind: str,
    quantum_vulnerable: bool,
    base_score: int,
    note: str,
    data_years: int,
    source: str = "sast",
) -> dict:
    score = compute_risk_score(base_score, quantum_vulnerable, data_years)
    severity = risk_severity(score)
    algo_props: dict = {"primitive": kind}
    if quantum_vulnerable:
        algo_props["nistQuantumSecurityLevel"] = 0

    return {
        "type": "cryptographic-asset",
        "bom-ref": f"{location}-{name}-{line}",
        "name": name,
        "properties": [
            {"name": "cryptobom:riskScore", "value": str(score)},
            {"name": "cryptobom:severity", "value": severity},
            {"name": "cryptobom:quantumVulnerable", "value": str(quantum_vulnerable).lower()},
            {"name": "cryptobom:dataYears", "value": str(data_years)},
            {"name": "cryptobom:source", "value": source},
            {"name": "cryptobom:note", "value": note},
        ],
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        },
        "evidence": {
            "occurrences": [{"location": location, "line": line}],
        },
    }


def make_protocol_component(
    location: str,
    line: int,
    name: str,
    note: str,
    data_years: int,
) -> dict:
    score = 80 if name in ("sslv2", "sslv3") else 65
    severity = risk_severity(score)
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"{location}-{name}-{line}",
        "name": name,
        "properties": [
            {"name": "cryptobom:riskScore", "value": str(score)},
            {"name": "cryptobom:severity", "value": severity},
            {"name": "cryptobom:quantumVulnerable", "value": "false"},
            {"name": "cryptobom:dataYears", "value": str(data_years)},
            {"name": "cryptobom:source", "value": "sast"},
            {"name": "cryptobom:note", "value": note},
        ],
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "tls"},
        },
        "evidence": {
            "occurrences": [{"location": location, "line": line}],
        },
    }


def scan_file(path: pathlib.Path, data_years: int) -> list[dict]:
    """Scan a single Python source file and return CycloneDX cryptographic-asset components."""
    try:
        source_text = path.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        print(f"WARN: Skipping {path}: {exc}", file=sys.stderr)
        return []

    aliases = collect_imports(tree)
    location = path.as_posix()
    findings: list[dict] = []
    seen_refs: set[str] = set()

    def add(comp: dict) -> None:
        if comp["bom-ref"] not in seen_refs:
            seen_refs.add(comp["bom-ref"])
            findings.append(comp)
            score = comp["properties"][0]["value"]
            print(f"{location}:{comp['evidence']['occurrences'][0]['line']}: "
                  f"Weak {comp['cryptoProperties']['assetType']} {comp['name']} (risk {score}/100)")

    for node in ast.walk(tree):
        # 1. Detect weak/quantum-vulnerable function calls (with import alias resolution)
        if isinstance(node, ast.Call):
            resolved = resolve_symbol(node.func, aliases)
            if resolved in WEAK_CALLS:
                name, kind, q_vuln, base, note = WEAK_CALLS[resolved]
                add(make_algorithm_component(location, node.lineno, name, kind, q_vuln, base, note, data_years))

            # 2. Detect hashlib.new("md5") / hashlib.new("sha1")
            elif resolved == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant):
                arg = node.args[0].value
                if isinstance(arg, str) and arg.lower() in WEAK_HASHLIB_NEW:
                    name, kind, q_vuln, base, note = WEAK_HASHLIB_NEW[arg.lower()]
                    add(make_algorithm_component(location, node.lineno, name, kind, q_vuln, base, note, data_years))

            # 3. Detect AES in ECB mode: AES.new(key, AES.MODE_ECB)
            if resolved in ("AES.new", "Crypto.Cipher.AES.new"):
                for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                    arg_sym = resolve_symbol(arg, aliases)
                    if arg_sym and arg_sym.endswith("MODE_ECB"):
                        add(make_algorithm_component(
                            location,
                            node.lineno,
                            "aes-ecb",
                            "block-cipher",
                            False,
                            65,
                            "ECB mode leaks plaintext patterns; use GCM or ChaCha20-Poly1305",
                            data_years,
                        ))

        # 4. Detect legacy SSL/TLS protocol constants
        elif isinstance(node, ast.Attribute):
            resolved = resolve_symbol(node, aliases)
            if resolved in WEAK_PROTOCOLS:
                name, note = WEAK_PROTOCOLS[resolved]
                add(make_protocol_component(location, node.lineno, name, note, data_years))

    return findings


def build_bom(components: list[dict], existing_bom: dict | None = None) -> dict:
    """Build a CycloneDX 1.6 CBOM document."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    version = (existing_bom.get("version", 0) + 1) if existing_bom else 1
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": version,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoBOM-Guard",
                        "version": "0.2.0",
                    }
                ]
            },
        },
        "components": components,
    }


def scan_directory(target: pathlib.Path, output: pathlib.Path, data_years: int = DATA_YEARS) -> dict:
    if not target.exists():
        raise FileNotFoundError(f"Scan target not found: {target}")

    files = [target] if target.is_file() else sorted(target.rglob("*.py"))
    found: list[dict] = []
    for path in files:
        found.extend(scan_file(path, data_years))

    bom = build_bom(found)
    with open(output, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)

    print(f"\nScanned {len(files)} file(s), found {len(found)} cryptographic asset(s). Saved to {output}")
    return bom


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard Python AST scanner")
    parser.add_argument("--target", default="samples", help="File or folder to scan (default: samples)")
    parser.add_argument("--output", default="cbom.json", help="Output CBOM JSON path (default: cbom.json)")
    parser.add_argument("--data-years", type=int, default=DATA_YEARS, help="Confidentiality lifetime in years (default: 10)")
    args = parser.parse_args()
    scan_directory(pathlib.Path(args.target), pathlib.Path(args.output), args.data_years)


if __name__ == "__main__":
    main()
