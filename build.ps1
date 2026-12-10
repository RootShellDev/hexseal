# HexSeal - builds the Windows installers (64 and 32 bit) and the update manifest
# Usage:  .\build.ps1          (both)
#         .\build.ps1 -Only x64

param([ValidateSet("all", "x64", "x86")][string]$Only = "all")

# Native tools (rustup, cargo, npm) write progress to stderr. Windows PowerShell
# would treat that as an error, so every native call goes through cmd and only
# the exit code decides about success.
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "`nFEHLER / ERROR: $text" -ForegroundColor Red; exit 1 }
function Run($command) {
    cmd /c "$command 2>&1"
    if ($LASTEXITCODE -ne 0) { Fail "$command (exit $LASTEXITCODE)" }
}

Step "Checking tools"
foreach ($tool in "cargo", "rustup", "npm") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Fail "$tool not found. Install Rust (https://rustup.rs) and Node.js (https://nodejs.org)."
    }
}

$targets = @()
if ($Only -in "all", "x64") { $targets += @{ triple = "x86_64-pc-windows-msvc"; arch = "x64"; platform = "windows-x86_64" } }
if ($Only -in "all", "x86") { $targets += @{ triple = "i686-pc-windows-msvc"; arch = "x86"; platform = "windows-i686" } }

Step "Installing Rust targets"
foreach ($t in $targets) { Run "rustup target add $($t.triple)" }

Step "Installing npm packages"
Run "npm ci --no-audit --no-fund"

# ----------------------------------------------------------- update signing
# The private key never leaves this PC and is not part of the repository.
# If it is lost, installed copies can no longer be updated automatically.
$keyDir = Join-Path $env:USERPROFILE ".hexseal"
$keyFile = Join-Path $keyDir "updater.key"
if (-not (Test-Path $keyFile)) {
    Step "Creating update signing key (one time)"
    New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
    Run "npx tauri signer generate --ci -w `"$keyFile`""
    Write-Host "  Key: $keyFile  -> bitte sicher aufbewahren / keep a backup!" -ForegroundColor Yellow
}
$pubkey = (Get-Content "$keyFile.pub" -Raw).Trim()
$confPath = Join-Path $PSScriptRoot "src-tauri\tauri.conf.json"
$confText = [IO.File]::ReadAllText($confPath)
$newText = [regex]::Replace($confText, '"pubkey"\s*:\s*"[^"]*"', ('"pubkey": "' + $pubkey + '"'))
if ($newText -ne $confText) {
    [IO.File]::WriteAllText($confPath, $newText, (New-Object Text.UTF8Encoding $false))
    Write-Host "  Public key written to tauri.conf.json" -ForegroundColor Green
}
$env:TAURI_SIGNING_PRIVATE_KEY = (Get-Content $keyFile -Raw).Trim()
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ""

Step "Running crypto test suite"
Run "cargo test -p hexseal-core --release"

foreach ($t in $targets) {
    Step "Building installer for $($t.triple)"
    Run "npx tauri build --target $($t.triple)"
}

# ------------------------------------------------------------ release files
Step "Preparing release folder"
$version = (Get-Content package.json -Raw | ConvertFrom-Json).version
$out = Join-Path $PSScriptRoot "release\$version"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$platforms = [ordered]@{}
foreach ($t in $targets) {
    $name = "HexSeal_${version}_$($t.arch)-setup.exe"
    $exe = "target\$($t.triple)\release\bundle\nsis\$name"
    if (-not (Test-Path $exe)) { Fail "missing $exe" }
    if (-not (Test-Path "$exe.sig")) { Fail "missing signature $exe.sig" }
    Copy-Item $exe $out -Force
    Copy-Item "$exe.sig" $out -Force
    $platforms[$t.platform] = [ordered]@{
        signature = (Get-Content "$exe.sig" -Raw).Trim()
        url       = "https://github.com/RootShellDev/hexseal/releases/download/v$version/$name"
    }
}
$manifest = [ordered]@{
    version  = $version
    notes    = "HexSeal $version - https://github.com/RootShellDev/hexseal/releases/tag/v$version"
    pub_date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    platforms = $platforms
}
[IO.File]::WriteAllText((Join-Path $out "latest.json"), ($manifest | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))

Step "Done"
Set-Content -Path build-done.txt -Value "OK"
Get-ChildItem $out | ForEach-Object { Write-Host "  $($_.FullName)" -ForegroundColor Green }
