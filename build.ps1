<#
.SYNOPSIS
    Codex-Proxy v1.0 Build, Test & Packaging Script (Windows x64 / x86)
#>
[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Config = "Release",
    [ValidateSet("x64", "x86")]
    [string]$Arch = "x64",
    [switch]$DynamicRuntime,
    [switch]$Clean,
    [switch]$RunTests,
    [switch]$Package,
    [string]$Generator = "",
    [string]$OutDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:Version = "1.0.0"
$script:RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:BuildDir = Join-Path $script:RootDir "build-$Arch"
$script:ReleaseName = "codex-proxy-v$script:Version-win-$Arch"
$script:ReleaseRoot = Join-Path $script:RootDir "release"
$script:OutputDir = if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir
} elseif ($Package) {
    Join-Path $script:ReleaseRoot $script:ReleaseName
} else {
    Join-Path $script:RootDir "output"
}
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$useStatic = -not $DynamicRuntime

function Write-Stage([string]$Text) { Write-Host "[*] $Text" -ForegroundColor Cyan }
function Write-Pass([string]$Text)  { Write-Host "[+] $Text" -ForegroundColor Green }
function Write-Fail([string]$Text)  { Write-Host "[x] $Text" -ForegroundColor Red }

function Get-PeArch([string]$Path) {
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $br = New-Object IO.BinaryReader($fs)
            $fs.Position = 0x3C
            $fs.Position = $br.ReadInt32() + 4
            switch ($br.ReadUInt16()) {
                0x014c { return "x86" }
                0x8664 { return "x64" }
                0xAA64 { return "arm64" }
                default { return "unknown" }
            }
        } finally { $fs.Dispose() }
    } catch { return "unknown" }
}

Write-Host ""
Write-Host "┌─ CODEX-PROXY BUILD PIPELINE (v$script:Version | $Config $Arch | $(if ($useStatic) { '/MT' } else { '/MD' })) ─┐" -ForegroundColor Cyan

# 1. Pre-flight dependency checks
$cmake = Get-Command cmake -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $cmake) { Write-Fail "CMake not found in PATH."; exit 1 }
$jsonHdr = Join-Path $script:RootDir "third_party\nlohmann\include\nlohmann\json.hpp"
if (-not (Test-Path -LiteralPath $jsonHdr -PathType Leaf)) { Write-Fail "Missing $jsonHdr"; exit 1 }
Write-Pass "Dependencies ready: $($cmake.Source)"

# 2. Configure & build
if ($Clean -and (Test-Path -LiteralPath $script:BuildDir)) {
    Remove-Item -Recurse -Force -LiteralPath $script:BuildDir
}
if (-not (Test-Path -LiteralPath $script:BuildDir)) {
    New-Item -ItemType Directory -Path $script:BuildDir -Force | Out-Null
}

Write-Stage "Configuring CMake ($script:BuildDir)..."
$cmakeArch = if ($Arch -eq "x64") { "x64" } else { "Win32" }
Push-Location $script:BuildDir
try {
    $cfgArgs = @("..")
    if ($Generator) { $cfgArgs += @("-G", $Generator) }
    if (-not $Generator -or $Generator -match '^Visual Studio\s') { $cfgArgs += @("-A", $cmakeArch) }
    $cfgArgs += ("-DSTATIC_RUNTIME=" + $(if ($useStatic) { "ON" } else { "OFF" }))
    $cfgArgs += ("-DBUILD_TESTS=" + $(if ($RunTests) { "ON" } else { "OFF" }))
    & cmake @cfgArgs
    if ($LASTEXITCODE -ne 0) { Write-Fail "CMake configure failed."; exit 1 }

    Write-Stage "Compiling targets ($Config $Arch)..."
    & cmake --build . --config $Config --parallel
    if ($LASTEXITCODE -ne 0) { Write-Fail "Build failed."; exit 1 }

    if ($RunTests) {
        Write-Stage "Running CTest suite..."
        & ctest -C $Config --output-on-failure
        if ($LASTEXITCODE -ne 0) { Write-Fail "CTest failed."; exit 1 }
        Write-Pass "All CTest suites passed."
    }
} finally {
    Pop-Location
}

# 3. Collect and verify PE architecture
function Resolve-BuiltBinary([string]$FileName) {
    $all = @(Get-ChildItem -Path $script:BuildDir -Recurse -Filter $FileName -File)
    $inCfg = @($all | Where-Object { $_.FullName -match "\\$Config\\" })
    $pick = @(if ($inCfg.Count -gt 0) { $inCfg } else { $all }) | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $pick) { Write-Fail "Missing artifact: $FileName"; exit 1 }
    $machine = Get-PeArch $pick.FullName
    if ($machine -ne $Arch) { Write-Fail "Arch mismatch for $FileName (got $machine, expected $Arch)"; exit 1 }
    Write-Pass "$FileName [$machine]"
    return $pick.FullName
}

$binProxyDll   = Resolve-BuiltBinary "codex_proxy.dll"
$binUserEnvDll = Resolve-BuiltBinary "userenv.dll"
$binCliExe     = Resolve-BuiltBinary "codex-proxy.exe"
$binLauncher   = Resolve-BuiltBinary "CodexLauncher.exe"
$binNativeHook = Resolve-BuiltBinary "CodexNativeHook.exe"

# 4. Stage distribution folder (clean rebuild for -Package; preserve runtime state for output\)
if ($Package -and (Test-Path -LiteralPath $script:OutputDir)) {
    Remove-Item -Recurse -Force -LiteralPath $script:OutputDir
}
$deskOut    = Join-Path $script:OutputDir "desktop"
$cliOut     = Join-Path $script:OutputDir "cli"
$scriptsOut = Join-Path $script:OutputDir "scripts"
foreach ($d in @($script:OutputDir, $deskOut, $cliOut, $scriptsOut)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

function Copy-LockedSafe([string]$Src, [string]$Dst) {
    try {
        Copy-Item -LiteralPath $Src -Destination $Dst -Force -ErrorAction Stop
    } catch {
        Write-Fail "Target file locked (close running Codex Desktop / CLI or pass -OutDir): $Dst"
        exit 1
    }
}

Write-Stage "Staging binaries into $script:OutputDir..."
Copy-LockedSafe $binLauncher   (Join-Path $deskOut "CodexLauncher.exe")
Copy-LockedSafe $binNativeHook (Join-Path $deskOut "CodexNativeHook.exe")
Copy-LockedSafe $binProxyDll   (Join-Path $deskOut "codex_proxy.dll")
Copy-LockedSafe $binProxyDll   (Join-Path $deskOut "version.dll")
Copy-LockedSafe $binCliExe     (Join-Path $cliOut  "codex-proxy.exe")
Copy-LockedSafe $binUserEnvDll (Join-Path $cliOut  "userenv.dll")
Copy-LockedSafe $binProxyDll   (Join-Path $cliOut  "codex_proxy.dll")

# 5. Emit clean human-readable default config.json
$buildDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$cfgText = @"
{
  "_comment": "Codex-Proxy Configuration",
  "_version": "$script:Version",
  "_build": {
    "date": "$buildDate",
    "config": "$Config",
    "arch": "$Arch"
  },
  "log_level": "info",
  "proxy": {
    "host": "127.0.0.1",
    "port": 7890,
    "type": "socks5",
    "username": "",
    "password": ""
  },
  "fake_ip": {
    "enabled": true,
    "cidr": "198.18.0.0/15"
  },
  "timeout": {
    "connect": 5000,
    "send": 5000,
    "recv": 5000
  },
  "desktop": {
    "chromium_proxy_args": true
  },
  "traffic_logging": false,
  "diagnostics": {
    "ip_probe": false
  },
  "ui": {
    "load_notify": "once"
  },
  "child_injection": true,
  "child_injection_mode": "filtered",
  "child_injection_exclude": [],
  "target_processes": [
    "ChatGPT.exe",
    "Codex.exe",
    "codex.exe",
    "codex-code-mode-host.exe",
    "codex-chrome-native-host.exe",
    "Skydive.exe",
    "node.exe"
  ],
  "proxy_rules": {
    "allowed_ports": [80, 443],
    "dns_mode": "direct",
    "ipv6_mode": "proxy",
    "udp_mode": "auto",
    "udp_fallback": "block",
    "routing": {
      "enabled": true,
      "priority_mode": "order",
      "default_action": "proxy",
      "use_default_private": true,
      "rules": []
    }
  }
}
"@ -replace "`r`n", "`n"
$cfgText += "`n"
[IO.File]::WriteAllText((Join-Path $deskOut "config.json"), $cfgText, $script:Utf8NoBom)
[IO.File]::WriteAllText((Join-Path $cliOut  "config.json"), $cfgText, $script:Utf8NoBom)

# 6. Copy clean entry launchers, internal scripts, guide & generate SHA256SUMS.txt
foreach ($bf in @("setup.bat", "doctor.bat")) {
    $sp = Join-Path $script:RootDir "scripts\$bf"
    if (Test-Path -LiteralPath $sp) { Copy-Item -LiteralPath $sp -Destination (Join-Path $script:OutputDir $bf) -Force }
}
foreach ($pf in @("setup.ps1", "doctor.ps1")) {
    $sp = Join-Path $script:RootDir "scripts\$pf"
    if (Test-Path -LiteralPath $sp) { Copy-Item -LiteralPath $sp -Destination (Join-Path $scriptsOut $pf) -Force }
}
$usageDoc = Join-Path $script:RootDir "docs\USAGE.md"
if (-not (Test-Path -LiteralPath $usageDoc -PathType Leaf)) {
    $usageDoc = Join-Path $script:RootDir "README.md"
}
if (Test-Path -LiteralPath $usageDoc -PathType Leaf) {
    Copy-Item -LiteralPath $usageDoc -Destination (Join-Path $script:OutputDir "使用说明.md") -Force
}

$hashList = New-Object System.Collections.Generic.List[string]
foreach ($rel in @(
    "desktop\CodexLauncher.exe", "desktop\CodexNativeHook.exe", "desktop\codex_proxy.dll", "desktop\version.dll",
    "cli\codex-proxy.exe", "cli\userenv.dll", "cli\codex_proxy.dll",
    "setup.bat", "doctor.bat", "scripts\setup.ps1", "scripts\doctor.ps1"
)) {
    $fp = Join-Path $script:OutputDir $rel
    if (Test-Path -LiteralPath $fp -PathType Leaf) {
        $h = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
        $hashList.Add("$h  $($rel -replace '\\','/')")
    }
}
[IO.File]::WriteAllText((Join-Path $script:OutputDir "SHA256SUMS.txt"), (($hashList -join "`n") + "`n"), $script:Utf8NoBom)
Write-Pass "SHA256SUMS.txt generated ($($hashList.Count) entries)."

# 7. Optional clean release zip archive (prefers Bandizip, then 7-Zip)
if ($Package) {
    $zipPath = Join-Path (Split-Path -Parent $script:OutputDir) ("$($script:ReleaseName).zip")
    $parentDir = Split-Path -Parent $script:OutputDir
    $leafName = Split-Path -Leaf $script:OutputDir
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -Force -LiteralPath $zipPath }

    $bz = Get-Command bz -ErrorAction SilentlyContinue | Select-Object -First 1
    $sevenZ = Get-Command 7z -ErrorAction SilentlyContinue | Select-Object -First 1
    Push-Location $parentDir
    try {
        if ($bz) {
            Write-Stage "Packing release archive via Bandizip ($zipPath)..."
            & $bz.Source c -r -y $zipPath $leafName
            if ($LASTEXITCODE -ne 0) { Write-Fail "Bandizip packing failed."; exit 1 }
            & $bz.Source t $zipPath
            if ($LASTEXITCODE -ne 0) { Write-Fail "Bandizip archive test failed."; exit 1 }
        } elseif ($sevenZ) {
            Write-Stage "Packing release archive via 7-Zip ($zipPath)..."
            & $sevenZ.Source a -tzip -y $zipPath $leafName
            if ($LASTEXITCODE -ne 0) { Write-Fail "7-Zip packing failed."; exit 1 }
            & $sevenZ.Source t $zipPath
            if ($LASTEXITCODE -ne 0) { Write-Fail "7-Zip archive test failed."; exit 1 }
        } else {
            Write-Fail "Neither Bandizip (bz) nor 7-Zip (7z) found in PATH."
            exit 1
        }
    } finally {
        Pop-Location
    }
    Write-Pass "Release archive verified: $zipPath"
}

Write-Host "└─ Build complete: $script:OutputDir ─┘" -ForegroundColor Cyan
