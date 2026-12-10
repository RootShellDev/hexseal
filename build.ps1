# HexSeal – builds the Windows installers (64 and 32 bit)
# Usage:  .\build.ps1          (both)
#         .\build.ps1 -Only x64

param([ValidateSet("all", "x64", "x86")][string]$Only = "all")

# Native tools (rustup, cargo, npm) write progress to stderr. Windows PowerShell
# would treat that as an error, so every native call goes through cmd and only
# the exit code decides about success.
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Run($command) {
    cmd /c "$command 2>&1"
    if ($LASTEXITCODE -ne 0) { Write-Host "`nFEHLER / ERROR: $command (exit $LASTEXITCODE)" -ForegroundColor Red; exit 1 }
}

Step "Checking tools"
foreach ($tool in "cargo", "rustup", "npm") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Host "$tool not found. Install Rust (https://rustup.rs) and Node.js (https://nodejs.org)." -ForegroundColor Red
        exit 1
    }
}

$targets = @()
if ($Only -in "all", "x64") { $targets += "x86_64-pc-windows-msvc" }
if ($Only -in "all", "x86") { $targets += "i686-pc-windows-msvc" }

Step "Installing Rust targets"
foreach ($t in $targets) { Run "rustup target add $t" }

Step "Installing npm packages"
Run "npm ci --no-audit --no-fund"

Step "Running crypto test suite"
Run "cargo test -p hexseal-core --release"

foreach ($t in $targets) {
    Step "Building installer for $t"
    Run "npx tauri build --target $t"
}

Step "Done"
Set-Content -Path build-done.txt -Value "OK"
foreach ($t in $targets) {
    Get-ChildItem "target\$t\release\bundle\nsis\*.exe" | ForEach-Object { Write-Host "  $($_.FullName)" -ForegroundColor Green }
}
