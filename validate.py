import argparse
import sys

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def validate_cbom(path: str = "cbom.json") -> bool:
    with open(path, "r", encoding="utf-8") as fh:
        data = fh.read()
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(data)
    if error is None:
        print(f"CBOM is valid (CycloneDX 1.6): {path}")
        return True
    print(f"CBOM validation FAILED for {path}:\n{error}", file=sys.stderr)
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate a CBOM against CycloneDX 1.6 JSON Schema")
    parser.add_argument("cbom", nargs="?", default="cbom.json", help="Path to CBOM JSON file")
    args = parser.parse_args()
    if not validate_cbom(args.cbom):
        sys.exit(1)


if __name__ == "__main__":
    main()
