import argparse
import json
import sys

from suggest import prop_map

BLOCKED = {
    "md5",
    "sha1",
    "des",
    "3des",
    "blowfish",
    "rc4",
    "aes-ecb",
    "sslv2",
    "sslv3",
    "tlsv1.0",
    "tlsv1.1",
}


def evaluate_gate(
    cbom_path: str = "cbom.json",
    max_risk: int | None = None,
    fail_on_quantum: bool = False,
) -> list[tuple[str, str]]:
    with open(cbom_path, "r", encoding="utf-8") as fh:
        components = json.load(fh).get("components", [])

    violations: list[tuple[str, str]] = []
    for c in components:
        if c.get("type") != "cryptographic-asset":
            continue
        ref = c.get("bom-ref", c.get("name", "unknown"))
        name = c.get("name", "").lower()
        props = prop_map(c)
        score = int(props.get("cryptobom:riskScore", "0"))
        is_quantum = props.get("cryptobom:quantumVulnerable") == "true"

        reasons = []
        if name in BLOCKED:
            reasons.append(f"blocked algorithm ({name.upper()})")
        if fail_on_quantum and is_quantum:
            reasons.append("quantum-vulnerable (NIST PQC level 0)")
        if max_risk is not None and score >= max_risk:
            reasons.append(f"risk score {score} >= threshold {max_risk}")

        if reasons:
            violations.append((ref, "; ".join(reasons)))

    return violations


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard CI/CD policy gate")
    parser.add_argument("--cbom", default="cbom.json", help="Path to CBOM JSON file")
    parser.add_argument("--max-risk", type=int, help="Fail if any finding reaches this risk score (0-100)")
    parser.add_argument("--fail-on-quantum", action="store_true", help="Fail on quantum-vulnerable assets (RSA/ECC/DSA)")
    args = parser.parse_args()

    violations = evaluate_gate(args.cbom, args.max_risk, args.fail_on_quantum)
    for ref, reason in violations:
        print(f"BLOCKED: {ref} — {reason}")

    if violations:
        print(f"\nBUILD FAILED: {len(violations)} policy violation(s) found")
        sys.exit(1)
    print("BUILD PASSED")


if __name__ == "__main__":
    main()
