import argparse
import datetime
import json
import pathlib
import socket
import ssl
import sys

from scan import DATA_YEARS, build_bom, compute_risk_score, risk_severity

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON", "AECDH", "ADH")
LEGACY_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def inspect_tls_endpoint(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    """Connect to a live TLS endpoint and return negotiated protocol, cipher, and certificate info."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            tls_version = tls_sock.version() or "unknown"
            cipher_name, cipher_proto, secret_bits = tls_sock.cipher() or ("unknown", "unknown", 0)
            cert = tls_sock.getpeercert() or {}

    subject = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    return {
        "host": host,
        "port": port,
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "cipher_proto": cipher_proto,
        "secret_bits": secret_bits,
        "cert_cn": subject.get("commonName", "unknown"),
        "cert_issuer": issuer.get("commonName", issuer.get("organizationName", "unknown")),
        "cert_not_after": cert.get("notAfter", "unknown"),
    }


def _check_expiry(not_after: str) -> tuple[bool, int | None]:
    if not not_after or not_after == "unknown":
        return False, None
    try:
        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        days_left = (expiry - datetime.datetime.now(datetime.timezone.utc)).days
        return days_left < 0, days_left
    except ValueError:
        return False, None


def tls_result_to_components(info: dict, data_years: int = DATA_YEARS) -> list[dict]:
    """Convert a TLS inspection result dict into CycloneDX 1.6 cryptographic-asset components."""
    target = f"{info['host']}:{info['port']}"
    tls_ver = info.get("tls_version", "unknown")
    cipher = info.get("cipher_name", "unknown")
    bits = info.get("secret_bits", 0)
    components: list[dict] = []

    # 1. Protocol asset
    is_legacy = tls_ver in LEGACY_TLS_VERSIONS
    proto_score = 80 if is_legacy else (40 if tls_ver == "TLSv1.2" else 20)
    proto_note = (
        f"Deprecated protocol {tls_ver} negotiated"
        if is_legacy
        else (
            "TLS 1.2 lacks mandatory modern PQC hybrid defaults; prefer TLS 1.3"
            if tls_ver == "TLSv1.2"
            else "TLS 1.3 active (note: passive sniffing cannot inspect certs without session secrets)"
        )
    )
    proto_props: dict = {"type": "tls"}
    if tls_ver and tls_ver != "unknown":
        proto_props["version"] = tls_ver.replace("TLSv", "")

    components.append({
        "type": "cryptographic-asset",
        "bom-ref": f"tls://{target}/protocol/{tls_ver.lower()}",
        "name": tls_ver.lower(),
        "properties": [
            {"name": "cryptobom:riskScore", "value": str(proto_score)},
            {"name": "cryptobom:severity", "value": risk_severity(proto_score)},
            {"name": "cryptobom:quantumVulnerable", "value": "false"},
            {"name": "cryptobom:dataYears", "value": str(data_years)},
            {"name": "cryptobom:source", "value": "tls-active"},
            {"name": "cryptobom:note", "value": proto_note},
        ],
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": proto_props,
        },
        "evidence": {
            "occurrences": [{"location": target, "line": 0}],
        },
    })

    # 2. Cipher suite asset
    upper_cipher = cipher.upper()
    weak_match = next((tok for tok in WEAK_CIPHER_TOKENS if tok in upper_cipher), None)
    is_pqc = any(tok in upper_cipher for tok in ("MLKEM", "ML-KEM", "KYBER"))
    uses_classical_kex = ("RSA" in upper_cipher or "ECDHE" in upper_cipher or "DHE" in upper_cipher or tls_ver == "TLSv1.3") and not is_pqc

    if weak_match:
        cipher_score = 80
        cipher_note = f"Weak cipher suite containing {weak_match} ({bits}-bit)"
        algo_name = weak_match.lower()
    elif uses_classical_kex:
        cipher_score = compute_risk_score(65, True, data_years)
        cipher_note = f"Cipher {cipher} ({bits}-bit) — classical key exchange vulnerable to HNDL unless hybrid PQC enabled"
        algo_name = cipher.lower()
    else:
        cipher_score = 25
        cipher_note = f"Cipher {cipher} ({bits}-bit)"
        algo_name = cipher.lower()

    algo_props: dict = {"primitive": "other"}
    if uses_classical_kex and not weak_match:
        algo_props["nistQuantumSecurityLevel"] = 0

    components.append({
        "type": "cryptographic-asset",
        "bom-ref": f"tls://{target}/cipher/{algo_name}",
        "name": algo_name,
        "properties": [
            {"name": "cryptobom:riskScore", "value": str(cipher_score)},
            {"name": "cryptobom:severity", "value": risk_severity(cipher_score)},
            {"name": "cryptobom:quantumVulnerable", "value": str(uses_classical_kex and not is_pqc).lower()},
            {"name": "cryptobom:dataYears", "value": str(data_years)},
            {"name": "cryptobom:source", "value": "tls-active"},
            {"name": "cryptobom:note", "value": cipher_note},
        ],
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        },
        "evidence": {
            "occurrences": [{"location": target, "line": 0}],
        },
    })

    # 3. Certificate advisory (expiry metadata)
    expired, days_left = _check_expiry(info.get("cert_not_after", "unknown"))
    if expired or (days_left is not None and days_left < 30):
        cert_score = 85 if expired else 60
        cert_note = (
            f"Certificate for {info.get('cert_cn')} EXPIRED (issuer: {info.get('cert_issuer')})"
            if expired
            else f"Certificate for {info.get('cert_cn')} expires in {days_left} day(s)"
        )
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"tls://{target}/certificate",
            "name": "tls-cert",
            "properties": [
                {"name": "cryptobom:riskScore", "value": str(cert_score)},
                {"name": "cryptobom:severity", "value": risk_severity(cert_score)},
                {"name": "cryptobom:quantumVulnerable", "value": "false"},
                {"name": "cryptobom:dataYears", "value": str(data_years)},
                {"name": "cryptobom:source", "value": "tls-active"},
                {"name": "cryptobom:note", "value": cert_note},
            ],
            "cryptoProperties": {
                "assetType": "certificate",
            },
            "evidence": {
                "occurrences": [{"location": target, "line": 0}],
            },
        })

    return components


def merge_into_cbom(cbom_path: pathlib.Path, target: str, new_components: list[dict]) -> dict:
    """Merge TLS findings for `target` into an existing CBOM without duplicating old entries."""
    existing_bom = None
    kept: list[dict] = []
    if cbom_path.exists():
        with open(cbom_path, "r", encoding="utf-8") as fh:
            existing_bom = json.load(fh)
        prefix = f"tls://{target}/"
        kept = [c for c in existing_bom.get("components", []) if not c.get("bom-ref", "").startswith(prefix)]

    bom = build_bom([*kept, *new_components], existing_bom=existing_bom)
    with open(cbom_path, "w", encoding="utf-8") as fh:
        json.dump(bom, fh, indent=2)
    return bom


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard active TLS endpoint scanner")
    parser.add_argument("--host", required=True, help="Hostname to scan (e.g. example.com)")
    parser.add_argument("--port", type=int, default=443, help="TCP port (default: 443)")
    parser.add_argument("--timeout", type=float, default=8.0, help="Socket timeout in seconds")
    parser.add_argument("--data-years", type=int, default=DATA_YEARS, help="Confidentiality lifetime in years")
    parser.add_argument("--merge", default="cbom.json", help="CBOM JSON path to merge findings into")
    args = parser.parse_args()

    try:
        info = inspect_tls_endpoint(args.host, args.port, args.timeout)
    except (OSError, ssl.SSLError) as exc:
        print(f"TLS scan failed for {args.host}:{args.port}: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Connected to {info['host']}:{info['port']}")
    print(f"  Protocol : {info['tls_version']}")
    print(f"  Cipher   : {info['cipher_name']} ({info['secret_bits']}-bit)")
    print(f"  Cert CN  : {info['cert_cn']} (issuer: {info['cert_issuer']}, expires: {info['cert_not_after']})")

    comps = tls_result_to_components(info, args.data_years)
    target = f"{info['host']}:{info['port']}"
    merge_into_cbom(pathlib.Path(args.merge), target, comps)
    print(f"Merged {len(comps)} TLS asset(s) into {args.merge}")


if __name__ == "__main__":
    main()
