import argparse
import difflib
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

from suggest import get_fix, prop_map

# Declarative auto-patch rules for vulnerable crypto/TLS configs and source code
PATCH_RULES = [
    # Nginx TLS -> TLS 1.3 + hybrid X25519+ML-KEM-768 key exchange
    (
        re.compile(r"ssl_protocols\s+[^;]+;"),
        "ssl_protocols TLSv1.3;",
        "Upgrade TLS protocols to TLS 1.3 only (RFC 8996)",
    ),
    (
        re.compile(r"ssl_ciphers\s+[^;]+;"),
        "ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-RSA-AES256-GCM-SHA384;",
        "Restrict ciphers to strong AEAD suites (drop 3DES/DES/RC4)",
    ),
    (
        re.compile(r"ssl_ecdh_curve\s+[^;]+;"),
        "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
        "Enable hybrid Post-Quantum key exchange (X25519+ML-KEM-768)",
    ),
    # Go legacy TLS
    (
        re.compile(r"tls\.VersionTLS1[01]\b"),
        "tls.VersionTLS13",
        "Upgrade Go MinVersion to TLS 1.3",
    ),
    # Java legacy ciphers / hashes / RSA-1024
    (
        re.compile(r'Cipher\.getInstance\("DES"\)'),
        'Cipher.getInstance("AES/GCM/NoPadding")',
        "Replace broken DES with AES/GCM/NoPadding",
    ),
    (
        re.compile(r'Cipher\.getInstance\("AES/ECB/[^"]+"\)'),
        'Cipher.getInstance("AES/GCM/NoPadding")',
        "Replace insecure AES/ECB with AES/GCM/NoPadding",
    ),
    (
        re.compile(r'MessageDigest\.getInstance\("MD5"\)'),
        'MessageDigest.getInstance("SHA-256")',
        "Replace broken MD5 with SHA-256",
    ),
    (
        re.compile(r"\.initialize\(1024\)"),
        ".initialize(3072) // Transitional minimum; plan ML-DSA / ML-KEM migration",
        "Upgrade RSA-1024 key size to 3072-bit minimum (transitional)",
    ),
    # Python legacy hashes / modes / TLS constants
    (
        re.compile(r"hashlib\.md5\("),
        "hashlib.sha256(",
        "Replace MD5 with SHA-256",
    ),
    (
        re.compile(r"hashlib\.sha1\("),
        "hashlib.sha256(",
        "Replace SHA-1 with SHA-256",
    ),
    (
        re.compile(r'hashlib\.new\("sha1"'),
        'hashlib.new("sha256"',
        "Replace dynamic SHA-1 with SHA-256",
    ),
    (
        re.compile(r"AES\.MODE_ECB"),
        "AES.MODE_GCM",
        "Replace AES.MODE_ECB with authenticated AES.MODE_GCM",
    ),
    (
        re.compile(r"ssl\.PROTOCOL_TLSv1_1\b"),
        "ssl.PROTOCOL_TLS_CLIENT  # enforce minimum_version = ssl.TLSVersion.TLSv1_3",
        "Replace deprecated ssl.PROTOCOL_TLSv1_1 with modern TLS client context",
    ),
    # C++ OpenSSL RSA-1024 bump
    (
        re.compile(r"RSA_generate_key\(1024,"),
        "RSA_generate_key(3072, /* transitional; plan ML-KEM/ML-DSA */",
        "Upgrade OpenSSL RSA-1024 key generation to 3072-bit",
    ),
]


def patch_text(original: str) -> tuple[str, list[str]]:
    updated = original
    applied: list[str] = []
    for pattern, replacement, reason in PATCH_RULES:
        new_text, count = pattern.subn(replacement, updated)
        if count > 0:
            updated = new_text
            applied.append(f"{reason} ({count} change{'s' if count != 1 else ''})")
    return updated, applied


def generate_remediations(
    cbom_path: pathlib.Path,
    target_root: pathlib.Path,
    out_dir: pathlib.Path,
    apply_in_place: bool = False,
) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    # Collect candidate files from CBOM plus any nginx/tls *.conf files under target_root
    candidates: set[pathlib.Path] = set()
    components: list[dict] = []
    if cbom_path.exists():
        with open(cbom_path, "r", encoding="utf-8") as fh:
            components = json.load(fh).get("components", [])
        for c in components:
            if c.get("type") != "cryptographic-asset":
                continue
            loc = c.get("evidence", {}).get("occurrences", [{}])[0].get("location", "")
            if loc and "!/" not in loc and not loc.startswith("10."):
                p = target_root / loc
                if p.is_file():
                    candidates.add(p)

    for conf in target_root.rglob("*.conf"):
        if conf.is_file():
            candidates.add(conf)

    patches: list[dict] = []
    combined_diff: list[str] = []

    for path in sorted(candidates):
        try:
            with open(path, "r", encoding="utf-8", newline="") as fh:
                original = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        updated, reasons = patch_text(original)
        if updated == original:
            continue

        rel = path.relative_to(target_root).as_posix()
        repo_rel = f"{target_root.name}/{rel}" if not target_root.is_absolute() else rel
        diff_lines = list(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{repo_rel}",
                tofile=f"b/{repo_rel}",
            )
        )
        diff_text = "".join(diff_lines)
        safe_name = rel.replace("/", "__") + ".patch"
        patch_file = out_dir / safe_name
        with open(patch_file, "w", encoding="utf-8", newline="") as fh:
            fh.write(diff_text)
        combined_diff.append(diff_text)

        if apply_in_place:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(updated)

        patches.append({"file": repo_rel, "patch_file": patch_file.as_posix(), "reasons": reasons})
        print(f"PATCH: {repo_rel} -> {patch_file.as_posix()} ({len(reasons)} rule(s))")

    # Save single combined patch (apply anytime with `git apply remediations/all-fixes.patch`)
    if combined_diff:
        with open(out_dir / "all-fixes.patch", "w", encoding="utf-8", newline="") as fh:
            fh.write("".join(combined_diff))

    # Build Pull Request description referencing CBOM findings & PQC caveats
    crypto_assets = [c for c in components if c.get("type") == "cryptographic-asset"]
    tier0 = [c for c in crypto_assets if prop_map(c).get("cryptobom:tier") == "Tier-0"]
    quantum = [c for c in crypto_assets if prop_map(c).get("cryptobom:quantumVulnerable") == "true"]

    pr_lines = [
        "# Chore(security): Migrate legacy crypto & enable hybrid PQC (`X25519+ML-KEM-768`)",
        "",
        "Generated automatically by **CryptoBOM-Guard Auto-Remediation Bot**.",
        "",
        "## Summary",
        f"- **Patched files:** {len(patches)}",
        f"- **Total CBOM cryptographic assets:** {len(crypto_assets)}",
        f"- **Tier-0 critical findings:** {len(tier0)}",
        f"- **Quantum-vulnerable findings:** {len(quantum)}",
        "",
        "## Automated Changes",
    ]
    for p in patches:
        pr_lines.append(f"### `{p['file']}`")
        for r in p["reasons"]:
            pr_lines.append(f"- {r}")
        pr_lines.append(f"- Patch artifact: `{p['patch_file']}`")
        pr_lines.append("")

    pr_lines.extend([
        "## Important Post-Quantum Migration Notes",
        "> **Key exchange vs. Certificates:** Enabling hybrid `X25519+ML-KEM-768` protects TLS *key exchange* against Harvest-Now-Decrypt-Later attacks. Legacy `RSA-1024` / `ECDSA` **certificates** must be replaced separately once your CA issues ML-DSA / dual-cert chains.",
        ">",
        "> **Verify before merging:** Run your service test suite and confirm TLS clients support TLS 1.3 and hybrid `X25519MLKEM768`.",
        "",
        "## Top CBOM Recommendations",
        "| Service | Asset | Risk | Action |",
        "| --- | --- | ---: | --- |",
    ])
    for c in sorted(
        crypto_assets,
        key=lambda x: -int(prop_map(x).get("cryptobom:riskScore", "0")),
    )[:10]:
        pm = prop_map(c)
        pr_lines.append(
            f"| `{pm.get('cryptobom:service', 'unknown')}` | `{c.get('name', '').upper()}` | {pm.get('cryptobom:riskScore', '0')} | {get_fix(c)} |"
        )

    pr_body_path = out_dir / "PR_BODY.md"
    pr_body_path.write_text("\n".join(pr_lines) + "\n", encoding="utf-8")
    print(f"\nSaved {len(patches)} patch file(s), combined all-fixes.patch, and {pr_body_path.as_posix()}")
    return patches


def open_github_pr(repo: str, token: str, head: str, base: str, title: str, body: str) -> None:
    """Open a real GitHub Pull Request via the REST API using Python stdlib."""
    url = f"https://api.github.com/repos/{repo}/pulls"
    payload = json.dumps({"title": title, "head": head, "base": base, "body": body}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "CryptoBOM-Guard-Bot/0.3.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            print(f"Pull Request created: {data.get('html_url')}")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"GitHub PR API error ({exc.code}): {detail}", file=sys.stderr)
        sys.exit(1)


def open_gitlab_mr(
    gitlab_url: str,
    project_id: str,
    token: str,
    source_branch: str,
    target_branch: str,
    title: str,
    description: str,
) -> str:
    """Open a real GitLab Merge Request via the REST v4 API using Python stdlib."""
    encoded_id = urllib.parse.quote(project_id, safe="")
    url = f"{gitlab_url.rstrip('/')}/api/v4/projects/{encoded_id}/merge_requests"
    payload = json.dumps({
        "source_branch": source_branch,
        "target_branch": target_branch,
        "title": title,
        "description": description,
        "remove_source_branch": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "PRIVATE-TOKEN": token,
            "Content-Type": "application/json",
            "User-Agent": "CryptoBOM-Guard-Bot/0.4.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            mr_url = data.get("web_url", "")
            print(f"GitLab Merge Request created: {mr_url}")
            return mr_url
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"GitLab MR API error ({exc.code}): {detail}", file=sys.stderr)
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="CryptoBOM-Guard Auto-Remediation Bot & GitHub/GitLab PR/MR generator")
    parser.add_argument("--cbom", default="cbom-full.json", help="Input CycloneDX CBOM JSON path")
    parser.add_argument("--target", default="samples", help="Root directory containing source/config files")
    parser.add_argument("--out-dir", default="remediations", help="Directory to save .patch files and PR_BODY.md")
    parser.add_argument("--apply", action="store_true", help="Apply patches in-place (default: dry-run patch files only)")
    parser.add_argument("--open-pr", action="store_true", help="Open a GitHub Pull Request via REST API")
    parser.add_argument("--open-mr", action="store_true", help="Open a GitLab Merge Request via REST v4 API")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""), help="GitHub repo (owner/name)")
    parser.add_argument("--gitlab-url", default=os.environ.get("CI_SERVER_URL", "https://gitlab.com"), help="GitLab server base URL")
    parser.add_argument("--gitlab-project", default=os.environ.get("CI_PROJECT_PATH", ""), help="GitLab project ID or namespace/project")
    parser.add_argument("--head", default="cryptobom/pqc-remediation", help="PR/MR source branch")
    parser.add_argument("--base", default="main", help="PR/MR target branch")
    args = parser.parse_args()

    out_dir = pathlib.Path(args.out_dir)
    generate_remediations(pathlib.Path(args.cbom), pathlib.Path(args.target), out_dir, apply_in_place=args.apply)

    title = "chore(security): remediate weak crypto & enable hybrid X25519+ML-KEM-768"
    if args.open_pr:
        token = os.environ.get("GITHUB_TOKEN", "")
        if not token or not args.repo:
            print("To open a live GitHub PR, set GITHUB_TOKEN and pass --repo owner/name (or GITHUB_REPOSITORY).", file=sys.stderr)
            sys.exit(1)
        body = (out_dir / "PR_BODY.md").read_text(encoding="utf-8")
        open_github_pr(args.repo, token, args.head, args.base, title, body)

    if args.open_mr:
        token = os.environ.get("GITLAB_TOKEN", "")
        if not token or not args.gitlab_project:
            print("To open a live GitLab MR, set GITLAB_TOKEN and pass --gitlab-project namespace/project (or CI_PROJECT_PATH).", file=sys.stderr)
            sys.exit(1)
        body = (out_dir / "PR_BODY.md").read_text(encoding="utf-8")
        open_gitlab_mr(args.gitlab_url, args.gitlab_project, token, args.head, args.base, title, body)


if __name__ == "__main__":
    main()
