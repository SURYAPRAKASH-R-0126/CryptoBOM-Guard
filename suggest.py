import argparse
import json
import pathlib

FIX = {
    "md5": "SHA-256 (passwords: Argon2 or bcrypt)",
    "sha1": "SHA-256 (passwords: Argon2 or bcrypt)",
    "des": "AES-256-GCM or ChaCha20-Poly1305",
    "3des": "AES-256-GCM or ChaCha20-Poly1305",
    "blowfish": "AES-256-GCM or ChaCha20-Poly1305",
    "rc4": "AES-256-GCM or ChaCha20-Poly1305",
    "aes-ecb": "AES-256-GCM (authenticated encryption with random nonce)",
    "rsa": "ML-KEM-768 (hybrid X25519+ML-KEM-768) for key exchange; ML-DSA for signatures and certs",
    "ecc": "ML-KEM-768 (hybrid X25519+ML-KEM-768) for key exchange; ML-DSA for signatures",
    "dsa": "ML-DSA (or Ed25519 during transition)",
    "sslv2": "Upgrade to TLS 1.3 (minimum TLS 1.2 with strong AEAD ciphers)",
    "sslv3": "Upgrade to TLS 1.3 (minimum TLS 1.2 with strong AEAD ciphers)",
    "tlsv1.0": "Upgrade to TLS 1.3 (RFC 8996 deprecates TLS 1.0)",
    "tlsv1.1": "Upgrade to TLS 1.3 (RFC 8996 deprecates TLS 1.1)",
    "sslv23-auto": "Use ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) with minimum_version = TLSVersion.TLSv1_2",
    "tlsv1.2": "Enable TLS 1.3 where supported and plan hybrid X25519+ML-KEM-768 key exchange",
    "tlsv1.3": "Plan hybrid X25519+ML-KEM-768 key exchange and ML-DSA certificates as CA support matures",
    "tls-cert": "Renew/replace certificate; plan migration to PQC-capable certificates (ML-DSA)",
}


def prop_map(component: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in component.get("properties", []) if "name" in p and "value" in p}


def get_fix(component: dict) -> str:
    name = component.get("name", "").lower()
    if name in FIX:
        return FIX[name]
    props = prop_map(component)
    if props.get("cryptobom:quantumVulnerable") == "true":
        return "Enable hybrid PQC key exchange (X25519+ML-KEM-768); replace RSA/ECC certs separately with ML-DSA"
    if props.get("cryptobom:source") == "tls-active":
        return "Restrict server cipher list to TLS 1.3 AEAD suites (AES-256-GCM / ChaCha20-Poly1305)"
    return "Review cryptographic usage against current NIST / OWASP guidelines"


def format_suggestions(cbom_path: pathlib.Path, markdown_out: pathlib.Path | None = None) -> list[dict]:
    with open(cbom_path, "r", encoding="utf-8") as fh:
        components = json.load(fh).get("components", [])

    items = []
    for c in components:
        if c.get("type") != "cryptographic-asset":
            continue
        props = prop_map(c)
        place = c.get("evidence", {}).get("occurrences", [{}])[0]
        score = int(props.get("cryptobom:riskScore", "0"))
        items.append({
            "name": c.get("name", "unknown"),
            "location": place.get("location", "unknown"),
            "line": place.get("line", 0),
            "score": score,
            "severity": props.get("cryptobom:severity", "LOW"),
            "fix": get_fix(c),
        })

    items.sort(key=lambda x: (-x["score"], x["location"], x["line"]))

    for item in items:
        loc = f"{item['location']}:{item['line']}" if item["line"] else item["location"]
        print(f"[{item['severity']:8s} {item['score']:3d}] {loc}: {item['name'].upper()} -> {item['fix']}")

    if markdown_out:
        lines = [
            "# CryptoBOM-Guard Remediation Plan",
            "",
            "| Severity | Risk | Algorithm | Location | Recommended Fix |",
            "| --- | ---: | --- | --- | --- |",
        ]
        for item in items:
            loc = f"`{item['location']}:{item['line']}`" if item["line"] else f"`{item['location']}`"
            lines.append(
                f"| {item['severity']} | {item['score']} | `{item['name'].upper()}` | {loc} | {item['fix']} |"
            )
        markdown_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"\nRemediation report saved to {markdown_out}")

    return items


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard remediation suggestion generator")
    parser.add_argument("--cbom", default="cbom.json", help="Path to CBOM JSON file")
    parser.add_argument("--markdown", help="Optional path to write a Markdown remediation report")
    args = parser.parse_args()
    md = pathlib.Path(args.markdown) if args.markdown else None
    format_suggestions(pathlib.Path(args.cbom), md)


if __name__ == "__main__":
    main()
