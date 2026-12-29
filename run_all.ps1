param(
    [string]$Target = "samples",
    [string]$Pcap = "samples\network\legacy_tls12.pcap",
    [string]$Owners = "samples\microservices\owners.json",
    [int]$DataYears = 10,
    [switch]$FailOnQuantum,
    [switch]$NoFail
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

# Ensure installed toolchains are reachable even before a Windows restart
$env:Path = "$env:USERPROFILE\.cargo\bin;C:\Program Files\Git\cmd;C:\Program Files\nodejs;C:\Program Files\Go\bin;" + $env:Path

Write-Host "`n=== 1. Rust + Tree-sitter Multi-Language & Binary Scan ===" -ForegroundColor Cyan
$rustExe = Join-Path $PSScriptRoot "scanner-rs\target\debug\cryptobom-scanner.exe"
if (-not (Test-Path -LiteralPath $rustExe)) {
    throw "Rust scanner binary not found at $rustExe. Build scanner-rs first."
}
& $rustExe --target $Target --output cbom-rust.json --owners $Owners --data-years $DataYears

Write-Host "`n=== 2. Go + Npcap Passive TLS Fingerprinter ===" -ForegroundColor Cyan
$goExe = Join-Path $PSScriptRoot "tls-sniffer-go\tls-sniffer.exe"
if (-not (Test-Path -LiteralPath $goExe)) {
    throw "Go TLS sniffer binary not found at $goExe. Build tls-sniffer-go first."
}
if (-not (Test-Path -LiteralPath $Pcap)) {
    & $goExe --gen-demo-pcap $Pcap
}
& $goExe --pcap $Pcap --merge cbom-rust.json --output cbom-full.json --data-years $DataYears

Write-Host "`n=== 3. Strict CycloneDX 1.6 Schema Validation ===" -ForegroundColor Cyan
python validate.py cbom-full.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "`n=== 4. Remediation Report (Markdown) ===" -ForegroundColor Cyan
python suggest.py --cbom cbom-full.json --markdown REMEDIATION.md

Write-Host "`n=== 5. Auto-Remediation Bot (Hybrid X25519+ML-KEM-768 Patches & PR Body) ===" -ForegroundColor Cyan
python remediate.py --cbom cbom-full.json --target $Target --out-dir remediations

Write-Host "`n=== 6. Sync CBOM & Build React + D3.js Dashboard ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "dashboard-ui\public" | Out-Null
Copy-Item -LiteralPath "cbom-full.json" -Destination "dashboard-ui\public\cbom.json" -Force
Push-Location -LiteralPath (Join-Path $PSScriptRoot "dashboard-ui")
npm.cmd run build
$buildExit = $LASTEXITCODE
Pop-Location
if ($buildExit -ne 0) { exit $buildExit }

Write-Host "`n=== 7. CI/CD Policy Gate ===" -ForegroundColor Cyan
$gateArgs = @("gate.py", "--cbom", "cbom-full.json")
if ($FailOnQuantum) { $gateArgs += "--fail-on-quantum" }
python @gateArgs
$gateExit = $LASTEXITCODE

if ($NoFail) {
    Write-Host "`nPipeline finished (gate exit code $gateExit suppressed by -NoFail)." -ForegroundColor Yellow
    exit 0
}
exit $gateExit
