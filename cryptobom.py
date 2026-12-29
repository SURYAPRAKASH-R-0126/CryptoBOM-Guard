import argparse
import pathlib
import sys

from dashboard import generate_dashboard
from gate import evaluate_gate
from scan import DATA_YEARS, scan_directory
from suggest import format_suggestions
from tls_scan import inspect_tls_endpoint, merge_into_cbom, tls_result_to_components
from validate import validate_cbom


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard unified scan pipeline")
    parser.add_argument("--target", default="samples", help="Source file or folder to scan (default: samples)")
    parser.add_argument("--cbom", default="cbom.json", help="Output CBOM JSON path (default: cbom.json)")
    parser.add_argument("--dashboard", default="dashboard.html", help="Output HTML dashboard path")
    parser.add_argument("--remediation", default="REMEDIATION.md", help="Output Markdown remediation report path")
    parser.add_argument("--data-years", type=int, default=DATA_YEARS, help="Confidentiality lifetime in years")
    parser.add_argument("--tls-host", help="Optional live TLS hostname to scan and merge (e.g. example.com)")
    parser.add_argument("--tls-port", type=int, default=443, help="TLS port (default: 443)")
    parser.add_argument("--max-risk", type=int, help="Policy gate max allowed risk score (0-100)")
    parser.add_argument("--fail-on-quantum", action="store_true", help="Fail gate on quantum-vulnerable assets")
    parser.add_argument("--no-fail", action="store_true", help="Report policy violations without non-zero exit")
    args = parser.parse_args()

    cbom_path = pathlib.Path(args.cbom)

    print("=== 1. Source Code Scan ===")
    scan_directory(pathlib.Path(args.target), cbom_path, args.data_years)

    if args.tls_host:
        print(f"\n=== 1b. Active TLS Scan ({args.tls_host}:{args.tls_port}) ===")
        info = inspect_tls_endpoint(args.tls_host, args.tls_port)
        comps = tls_result_to_components(info, args.data_years)
        merge_into_cbom(cbom_path, f"{info['host']}:{info['port']}", comps)
        print(f"Merged {len(comps)} TLS asset(s) from {args.tls_host}:{args.tls_port}")

    print("\n=== 2. CycloneDX 1.6 Validation ===")
    if not validate_cbom(str(cbom_path)):
        sys.exit(1)

    print("\n=== 3. Remediation Suggestions ===")
    format_suggestions(cbom_path, pathlib.Path(args.remediation))

    print("\n=== 4. Dashboard Generation ===")
    generate_dashboard(cbom_path, pathlib.Path(args.dashboard))

    print("\n=== 5. Policy Gate ===")
    violations = evaluate_gate(str(cbom_path), args.max_risk, args.fail_on_quantum)
    for ref, reason in violations:
        print(f"BLOCKED: {ref} — {reason}")

    if violations:
        print(f"\nBUILD FAILED: {len(violations)} policy violation(s) found")
        if not args.no_fail:
            sys.exit(1)
    else:
        print("BUILD PASSED")


if __name__ == "__main__":
    main()
