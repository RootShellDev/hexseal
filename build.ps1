# HexSeal – builds the Windows installers (64 and 32 bit)
# Usage:  .\build.ps1          (both)
#         .\build.ps1 -Only x64

param([ValidateSet("all", "x64", "x86")][string]$Only = "all")

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }

Step "Checking tools"
foreach ($tool in "cargo", "rustup", "npm") {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool not found. Install Rust (https://rustup.rs) and Node.js (https://nodejs.org)."
    }
}

$targets = @()
if ($Only -in "all", "x64") { $targets += "x86_64-pc-windows-msvc" }
if ($Only -in "all", "x86") { $targets += "i686-pc-windows-msvc" }

Step "Installing Rust targets"
foreach ($t in $targets) { rustup target add $t | Out-Null }

Step "Installing npm packages"
npm ci
if ($LASTEXITCODE -ne 0) { npm install }

Step "Running crypto test suite"
cargo test -p hexseal-core --release
if ($LASTEXITCODE -ne 0) { throw "Tests failed - build aborted." }

foreach ($t in $targets) {
    Step "Building installer for $t"
    npx tauri build --target $t
    if ($LASTEXITCODE -ne 0) { throw "Build for $t failed." }
}

Step "Done"
Set-Content -Path build-done.txt -Value "OK"
foreach ($t in $targets) {
    Get-ChildItem "target\$t\release\bundle\nsis\*.exe" | ForEach-Object { Write-Host "  $($_.FullName)" -ForegroundColor Green }
}
