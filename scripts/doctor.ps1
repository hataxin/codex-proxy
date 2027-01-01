<#
.SYNOPSIS
    Codex-Proxy Diagnostic, Deployment & Hook Management CLI
#>
[CmdletBinding()]
param(
    [ValidateSet("Diagnose", "Setup", "Repair", "Uninstall", "EnableNativeHook", "DisableNativeHook", "SyncNativeHook")]
    [string]$Action = "Diagnose",
    [string]$InstallDir = "",
    [string]$ProxyHost = "",
    [int]$ProxyPort = 0,
    [ValidateSet("", "socks5", "http")]
    [string]$ProxyType = "",
    [switch]$DeployCliSideload,
    [switch]$CreateShortcut,
    [switch]$EnableNativeHook,
    [switch]$RegisterLogonSync,
    [switch]$OverwriteConfig,
    [switch]$Purge,
    [switch]$Yes,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

$script:ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:RootDir = $script:ScriptDir
if ((Split-Path -Leaf $script:ScriptDir) -match '^(scripts|launcher)$') {
    $parent = Split-Path -Parent $script:ScriptDir
    if (Test-Path -LiteralPath (Join-Path $parent "output\desktop")) {
        $script:RootDir = Join-Path $parent "output"
    } elseif (Test-Path -LiteralPath (Join-Path $parent "desktop")) {
        $script:RootDir = $parent
    }
}

$script:DesktopDir = Join-Path $script:RootDir "desktop"
$script:CliDir     = Join-Path $script:RootDir "cli"
$script:Utf8NoBom  = New-Object System.Text.UTF8Encoding($false)
$script:Report     = New-Object System.Collections.ArrayList
$script:ProbePorts = @(7890, 7897, 7891, 10808, 10809, 1080, 8118)

function Write-GroupHeader([string]$Title) {
    if (-not $Json) {
        Write-Host ""
        Write-Host "── $Title ──" -ForegroundColor Cyan
    }
}

function Record-Check {
    param(
        [ValidateSet("Pass", "Info", "Warn", "Fail")][string]$Status,
        [string]$Id,
        [string]$Detail,
        [string]$Advice = ""
    )
    [void]$script:Report.Add([pscustomobject]@{
        status = $Status
        id     = $Id
        detail = $Detail
        advice = $Advice
    })
    if (-not $Json) {
        $fg = @{ Pass = "Green"; Info = "Cyan"; Warn = "Yellow"; Fail = "Red" }[$Status]
        $tag = @{ Pass = "PASS"; Info = "INFO"; Warn = "WARN"; Fail = "FAIL" }[$Status]
        Write-Host ("  [{0}] {1,-22} {2}" -f $tag, $Id, $Detail) -ForegroundColor $fg
        if ($Advice) {
            Write-Host ("         -> {0}" -f $Advice) -ForegroundColor DarkGray
        }
    }
}

function Read-PeMachine([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return "missing" }
    try {
        $fs = [IO.File]::Open($FilePath, 'Open', 'Read', 'ReadWrite')
        try {
            $br = New-Object IO.BinaryReader($fs)
            if ($br.ReadUInt16() -ne 0x5A4D) { return "non-pe" }
            $fs.Position = 0x3C
            $fs.Position = $br.ReadInt32()
            if ($br.ReadUInt32() -ne 0x00004550) { return "non-pe" }
            switch ($br.ReadUInt16()) {
                0x014c { return "x86" }
                0x8664 { return "x64" }
                0xAA64 { return "arm64" }
                default { return "other" }
            }
        } finally { $fs.Dispose() }
    } catch { return "unreadable" }
}

function Measure-ProxyEndpoint([string]$HostAddr, [int]$Port, [string]$Proto) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $tcp = $null
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($HostAddr, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(2200, $false)) { return $null }
        $tcp.EndConnect($ar)
        $st = $tcp.GetStream()
        $st.ReadTimeout = 2200
        $st.WriteTimeout = 2200

        $ok = $false
        if ($Proto -eq "socks5") {
            $st.Write([byte[]]@(0x05, 0x01, 0x00), 0, 3)
            $r1 = New-Object byte[] 2
            if ($st.Read($r1, 0, 2) -eq 2 -and $r1[0] -eq 0x05 -and $r1[1] -eq 0x00) {
                $hb = [Text.Encoding]::ASCII.GetBytes("api.openai.com")
                $buf = New-Object System.Collections.Generic.List[byte]
                $buf.AddRange([byte[]]@(0x05, 0x01, 0x00, 0x03, [byte]$hb.Length))
                $buf.AddRange($hb)
                $buf.Add([byte]((443 -shr 8) -band 0xFF))
                $buf.Add([byte](443 -band 0xFF))
                $bytes = $buf.ToArray()
                $st.Write($bytes, 0, $bytes.Length)
                $r2 = New-Object byte[] 10
                $n = $st.Read($r2, 0, 4)
                $ok = ($n -ge 4 -and $r2[0] -eq 0x05 -and $r2[1] -eq 0x00)
            }
        } else {
            $req = [Text.Encoding]::ASCII.GetBytes("CONNECT api.openai.com:443 HTTP/1.1`r`nHost: api.openai.com:443`r`n`r`n")
            $st.Write($req, 0, $req.Length)
            $buf = New-Object byte[] 256
            $n = $st.Read($buf, 0, $buf.Length)
            $ok = ($n -gt 0 -and ([Text.Encoding]::ASCII.GetString($buf, 0, $n) -match '^HTTP/1\.[01]\s+200\b'))
        }
        $sw.Stop()
        if ($ok) { return [int]$sw.ElapsedMilliseconds }
        return $null
    } catch { return $null }
    finally { if ($tcp) { $tcp.Dispose() } }
}

function Discover-UpstreamProxy([string]$PrefHost, [int]$PrefPort, [string]$PrefProto) {
    $queue = New-Object System.Collections.ArrayList
    $seen = @{}
    function Enqueue([string]$h, [int]$p, [string]$t, [string]$origin) {
        if (-not $h -or $p -le 0 -or $p -gt 65535) { return }
        $k = "$h`:$p`:$t"
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        [void]$queue.Add([pscustomobject]@{ Host = $h; Port = $p; Type = $t; Origin = $origin })
    }

    if ($PrefPort -gt 0) {
        $h = if ($PrefHost) { $PrefHost } else { "127.0.0.1" }
        if ($PrefProto) { Enqueue $h $PrefPort $PrefProto "cli-arg" }
        else { Enqueue $h $PrefPort "socks5" "cli-arg"; Enqueue $h $PrefPort "http" "cli-arg" }
    }

    foreach ($cfg in @((Join-Path $script:DesktopDir "config.json"), (Join-Path $script:CliDir "config.json"))) {
        if (Test-Path -LiteralPath $cfg -PathType Leaf) {
            try {
                $doc = Get-Content -LiteralPath $cfg -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($doc.proxy -and [int]$doc.proxy.port -gt 0) {
                    $tp = if ($doc.proxy.type) { ([string]$doc.proxy.type).ToLower() } else { "socks5" }
                    Enqueue ([string]$doc.proxy.host) ([int]$doc.proxy.port) $tp "config.json"
                }
            } catch { }
        }
    }

    foreach ($ev in @("ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY")) {
        $val = [Environment]::GetEnvironmentVariable($ev)
        if ($val -and $val -match '^(socks5h?|https?)://([^:/]+):(\d+)') {
            Enqueue $Matches[2] ([int]$Matches[3]) $(if ($Matches[1] -like "socks*") { "socks5" } else { "http" }) "env:$ev"
        }
    }

    try {
        $inet = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
        if ($inet -and $inet.ProxyEnable -eq 1 -and $inet.ProxyServer -match '([^=;:]+):(\d+)') {
            Enqueue $Matches[1] ([int]$Matches[2]) "socks5" "win-sysproxy"
            Enqueue $Matches[1] ([int]$Matches[2]) "http" "win-sysproxy"
        }
    } catch { }

    foreach ($p in $script:ProbePorts) {
        Enqueue "127.0.0.1" $p "socks5" "common-port"
        Enqueue "127.0.0.1" $p "http" "common-port"
    }

    $portOpenCache = @{}
    foreach ($cand in $queue) {
        $addrKey = "$($cand.Host):$($cand.Port)"
        if (-not $portOpenCache.ContainsKey($addrKey)) {
            $t = New-Object Net.Sockets.TcpClient
            try {
                $ar = $t.BeginConnect($cand.Host, $cand.Port, $null, $null)
                $portOpenCache[$addrKey] = $ar.AsyncWaitHandle.WaitOne(350, $false) -and $t.Connected
            } catch { $portOpenCache[$addrKey] = $false }
            finally { $t.Dispose() }
        }
        if (-not $portOpenCache[$addrKey]) { continue }
        $ms = Measure-ProxyEndpoint $cand.Host $cand.Port $cand.Type
        if ($null -ne $ms) {
            return [pscustomobject]@{
                Host      = $cand.Host
                Port      = $cand.Port
                Type      = $cand.Type
                Origin    = $cand.Origin
                LatencyMs = $ms
            }
        }
    }
    return $null
}

function Inspect-CodexTargets {
    $res = [ordered]@{
        DesktopMsix     = $null
        DesktopUnpacked = @()
        CliBinaries     = @()
        IdeBinaries     = @()
    }

    $pkg = Get-AppxPackage -Name "OpenAI.Codex" -ErrorAction SilentlyContinue | Select-Object -First 1
    $winApps = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps"
    $alias = ""
    if ($pkg) {
        $a = Join-Path $winApps "$($pkg.PackageFamilyName)\chatgpt-desktop.exe"
        if (Test-Path -LiteralPath $a) { $alias = $a }
    }
    if (-not $alias -and (Test-Path -LiteralPath (Join-Path $winApps "chatgpt-desktop.exe"))) {
        $alias = Join-Path $winApps "chatgpt-desktop.exe"
    }
    if ($pkg -or $alias) {
        $res.DesktopMsix = [pscustomobject]@{
            Version         = if ($pkg) { [string]$pkg.Version } else { "unknown" }
            PackageFullName = if ($pkg) { [string]$pkg.PackageFullName } else { "" }
            InstallLocation = if ($pkg) { [string]$pkg.InstallLocation } else { "" }
            Alias           = $alias
        }
    }

    foreach ($dir in @(
        (Join-Path $env:LOCALAPPDATA "Programs\Codex"),
        (Join-Path $env:LOCALAPPDATA "Programs\ChatGPT"),
        (Join-Path $env:ProgramFiles "Codex")
    )) {
        foreach ($n in @("ChatGPT.exe", "Codex.exe")) {
            $fp = Join-Path $dir $n
            if (Test-Path -LiteralPath $fp -PathType Leaf) { $res.DesktopUnpacked += $fp }
        }
    }

    $seen = @{}
    $cliList = @(
        (Join-Path $HOME ".local\bin\codex.exe"),
        (Join-Path $HOME ".codex\bin\codex.exe"),
        (Join-Path $HOME ".cargo\bin\codex.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Codex\codex.exe"),
        (Join-Path $env:APPDATA "npm\node_modules\@openai\codex\vendor\x86_64-pc-windows-msvc\codex\codex.exe")
    )
    $cmd = Get-Command "codex.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { $cliList += $cmd.Source }
    if ($InstallDir -and (Test-Path -LiteralPath (Join-Path $InstallDir "codex.exe"))) {
        $cliList = @((Join-Path $InstallDir "codex.exe")) + $cliList
    }
    foreach ($c in $cliList) {
        if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) {
            $full = [IO.Path]::GetFullPath($c)
            $k = $full.ToLowerInvariant()
            if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $res.CliBinaries += $full }
        }
    }

    foreach ($extBase in @((Join-Path $HOME ".vscode\extensions"), (Join-Path $HOME ".cursor\extensions"))) {
        if (-not (Test-Path -LiteralPath $extBase)) { continue }
        Get-ChildItem -LiteralPath $extBase -Directory -Filter "openai.chatgpt-*" -ErrorAction SilentlyContinue | ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Recurse -Filter "codex.exe" -File -ErrorAction SilentlyContinue | ForEach-Object {
                $res.IdeBinaries += $_.FullName
            }
        }
    }
    return $res
}

function Write-ProxyConfigFile([string]$Path, [string]$HostVal, [int]$PortVal, [string]$ProtoVal) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $doc = [IO.File]::ReadAllText($Path, $script:Utf8NoBom) | ConvertFrom-Json
    if ($null -eq $doc.PSObject.Properties["proxy"]) {
        $doc | Add-Member -NotePropertyName proxy -NotePropertyValue ([pscustomobject]@{})
    }
    $doc.proxy.host = $HostVal
    $doc.proxy.port = $PortVal
    $doc.proxy.type = $ProtoVal

    $bakDir = Join-Path $env:LOCALAPPDATA "codex-proxy\config-backups"
    if (-not (Test-Path -LiteralPath $bakDir)) { New-Item -ItemType Directory -Path $bakDir -Force | Out-Null }
    Copy-Item -LiteralPath $Path -Destination (Join-Path $bakDir ("config-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json")) -Force
    [IO.File]::WriteAllText($Path, (($doc | ConvertTo-Json -Depth 10) + "`n"), $script:Utf8NoBom)
    return $true
}

function Test-AdminToken {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-NativeHookBinary([string]$ExePath, [string[]]$ArgsList, [switch]$AllowUac) {
    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return 4 }
    $p = Start-Process -FilePath $ExePath -ArgumentList $ArgsList -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -eq 5 -and $AllowUac -and -not (Test-AdminToken)) {
        $go = $Yes
        if (-not $go -and -not $Json) {
            $ans = Read-Host "MSIX 原生挂钩需要 UAC 提权，是否继续? (Y/n)"
            $go = [string]::IsNullOrWhiteSpace($ans) -or ($ans -match '^(y|yes)$')
        }
        if ($go) {
            try { return (Start-Process -FilePath $ExePath -ArgumentList $ArgsList -Verb RunAs -Wait -PassThru).ExitCode }
            catch { return 5 }
        }
    }
    return $p.ExitCode
}

function Ensure-LogonSyncTask([string]$NativeHookExe) {
    $name = "CodexProxyNativeHookSync"
    try {
        $lvl = if (Test-AdminToken) { "Highest" } else { "Limited" }
        $act = New-ScheduledTaskAction -Execute $NativeHookExe -Argument "--sync --silent"
        $trg = New-ScheduledTaskTrigger -AtLogOn -User ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
        $prn = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel $lvl
        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
        Register-ScheduledTask -TaskName $name -Action $act -Trigger $trg -Principal $prn -Settings $set -Force | Out-Null
        Record-Check Pass "LOGON_SYNC_TASK" "已注册登录自动续钩任务 ($name, RunLevel=$lvl, 重启自动恢复)"
    } catch {
        Record-Check Warn "LOGON_SYNC_TASK" "登录续钩任务注册失败: $($_.Exception.Message)"
    }
}

function Remove-LogonSyncTask {
    $name = "CodexProxyNativeHookSync"
    try {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop
            Record-Check Pass "LOGON_SYNC_REMOVED" "已移除计划任务 $name"
        }
    } catch {
        Record-Check Warn "LOGON_SYNC_REMOVED" "计划任务移除失败: $($_.Exception.Message)"
    }
}

# ============================================================================
# Diagnostic Checks
# ============================================================================
Write-GroupHeader "1. Codex 目标程序检测"
$targets = Inspect-CodexTargets

if ($targets.DesktopMsix) {
    $m = $targets.DesktopMsix
    $statePath = Join-Path $script:DesktopDir "native_hook_package.txt"
    $saved = if (Test-Path -LiteralPath $statePath) { (Get-Content -LiteralPath $statePath -Raw -Encoding UTF8).Trim() } else { "" }
    $bootTime = $null
    try { $bootTime = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).LastBootUpTime } catch { }
    $armedAfterBoot = $false
    if ($saved -and $saved -eq $m.PackageFullName -and (Test-Path -LiteralPath $statePath)) {
        $mtime = (Get-Item -LiteralPath $statePath).LastWriteTime
        $armedAfterBoot = ($null -eq $bootTime) -or ($mtime -ge $bootTime)
    }
    if ($saved -and $saved -eq $m.PackageFullName -and -not $armedAfterBoot) {
        Record-Check Warn "DESKTOP_MSIX" "OpenAI.Codex v$($m.Version) ($($m.Alias))" "原生挂钩记录早于本次开机，重启后尚未恢复；请运行 setup.bat 按 [3] 或 [1] 重新激活"
    } else {
        $note = if ($saved -and $saved -eq $m.PackageFullName) { "原生挂钩已在本次开机后激活（匹配当前版本）" }
                elseif ($saved) { "挂钩记录为旧版 $saved，建议运行 -Action SyncNativeHook" }
                else { "本目录无原生挂钩记录" }
        Record-Check Pass "DESKTOP_MSIX" "OpenAI.Codex v$($m.Version) ($($m.Alias))" $note
    }
} else {
    Record-Check Info "DESKTOP_MSIX" "未检测到 MSIX 版 OpenAI.Codex"
}

foreach ($u in $targets.DesktopUnpacked) {
    Record-Check Pass "DESKTOP_UNPACKED" "$u (arch=$(Read-PeMachine $u))"
}

if ($targets.CliBinaries.Count -gt 0) {
    foreach ($c in $targets.CliBinaries) {
        $dir = Split-Path -Parent $c
        $has = (Test-Path (Join-Path $dir "userenv.dll")) -and (Test-Path (Join-Path $dir "codex_proxy.dll"))
        $mode = if ($has) { "userenv.dll 侧载已部署" } else { "零侵入模式 (cli\codex-proxy.exe)" }
        Record-Check Pass "CODEX_CLI" "$c (arch=$(Read-PeMachine $c)) [$mode]"
    }
} else {
    Record-Check Info "CODEX_CLI" "未检测到独立 codex.exe"
}

foreach ($ide in $targets.IdeBinaries) {
    Record-Check Pass "CODEX_IDE_EXT" $ide
}

Write-GroupHeader "2. 构建产物完整性"
foreach ($item in @(
    @{ P = (Join-Path $script:DesktopDir "CodexLauncher.exe");   L = "Desktop Launcher" },
    @{ P = (Join-Path $script:DesktopDir "CodexNativeHook.exe"); L = "Native MSIX Hook" },
    @{ P = (Join-Path $script:DesktopDir "codex_proxy.dll");     L = "Desktop Proxy DLL" },
    @{ P = (Join-Path $script:DesktopDir "config.json");         L = "Desktop Config" },
    @{ P = (Join-Path $script:CliDir "codex-proxy.exe");         L = "CLI Wrapper" },
    @{ P = (Join-Path $script:CliDir "userenv.dll");             L = "CLI UserEnv Shim" },
    @{ P = (Join-Path $script:CliDir "codex_proxy.dll");         L = "CLI Proxy DLL" },
    @{ P = (Join-Path $script:CliDir "config.json");             L = "CLI Config" }
)) {
    if (Test-Path -LiteralPath $item.P -PathType Leaf) {
        $arch = if ($item.P -match '\.(exe|dll)$') { " [$(Read-PeMachine $item.P)]" } else { "" }
        Record-Check Pass "ARTIFACT" "$($item.L): $($item.P)$arch"
    } else {
        Record-Check Warn "ARTIFACT_MISSING" "缺失 $($item.L): $($item.P)" "运行 .\build.ps1 重新打包"
    }
}

function Test-CodexBackendProbe([string]$HostAddr, [int]$Port) {
    if ($Port -le 0 -or $HostAddr -notin "127.0.0.1", "localhost") { return $null }
    try {
        $tls = [Net.SecurityProtocolType]::Tls12
        if ([Enum]::IsDefined([Net.SecurityProtocolType], 12288)) { $tls = $tls -bor [Net.SecurityProtocolType]12288 }
        [Net.ServicePointManager]::SecurityProtocol = $tls
    } catch { }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $resp = $null
    try {
        $req = [Net.HttpWebRequest][Net.WebRequest]::Create("https://codex-cloud-backend.chatgpt.com/")
        $req.Method = "HEAD"
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false
        $req.Proxy = New-Object Net.WebProxy("http://127.0.0.1:$Port", $false)
        $req.Timeout = 4000
        $req.ReadWriteTimeout = 4000
        try { $resp = [Net.HttpWebResponse]$req.GetResponse() }
        catch [Net.WebException] { $resp = $_.Exception.Response -as [Net.HttpWebResponse] }
        if ($null -eq $resp) { return $null }
        $code = [int]$resp.StatusCode
        $sw.Stop()
        $ok = (($code -ge 200 -and $code -lt 400) -or $code -in 401, 404, 405)
        return [pscustomobject]@{ Ready = $ok; StatusCode = $code; Ms = [int]$sw.ElapsedMilliseconds }
    } catch { return $null }
    finally { if ($resp) { $resp.Dispose() } }
}

Write-GroupHeader "3. 上游代理实测 (api.openai.com:443 & codex-cloud-backend)"
$upstream = Discover-UpstreamProxy -PrefHost $ProxyHost -PrefPort $ProxyPort -PrefProto $ProxyType
if ($upstream) {
    Record-Check Pass "UPSTREAM_TUNNEL" "$($upstream.Type)://$($upstream.Host):$($upstream.Port) 连通 ($($upstream.LatencyMs)ms, source=$($upstream.Origin))"
    $backend = Test-CodexBackendProbe $upstream.Host $upstream.Port
    if ($backend -and $backend.Ready) {
        Record-Check Pass "CODEX_BACKEND" "https://codex-cloud-backend.chatgpt.com/ 可达 (HTTP $($backend.StatusCode), $($backend.Ms)ms，支持零注入直启与 .env 共享)"
    } else {
        Record-Check Info "CODEX_BACKEND" "当前端口为纯 SOCKS5 或 HTTPS 探测未命中（原生挂钩与 CLI 仍可正常走 SOCKS5 隧道）"
    }
} else {
    Record-Check Warn "UPSTREAM_FAIL" "未探测到可直通 api.openai.com:443 的本地代理端口" "确认代理软件已启动，或在 setup.bat 中按 [P] 指定端口"
}

Write-GroupHeader "4. 日志摘要"
$logDirs = @(@(
    (Join-Path $script:DesktopDir "logs"),
    (Join-Path $script:CliDir "logs"),
    (Join-Path $env:TEMP "codex-proxy-logs")
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)

if ($logDirs.Count -eq 0) {
    Record-Check Info "LOGS" "暂无日志文件"
} else {
    foreach ($ld in $logDirs) {
        $latest = Get-ChildItem -LiteralPath $ld -Filter "proxy-*.log" -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latest) {
            $lines = @(Get-Content -LiteralPath $latest.FullName -Tail 200 -Encoding UTF8 -ErrorAction SilentlyContinue)
            $okN = @($lines | Where-Object { $_ -match '隧道建立成功|HTTP CONNECT: 连接成功' }).Count
            $errN = @($lines | Where-Object { $_ -match '\[错误\]' }).Count
            Record-Check Info "LOG_TAIL" "$($latest.FullName) (最近200行: 隧道=$okN, 错误=$errN)"
        }
    }
}

# ============================================================================
# Action Dispatch
# ============================================================================
if ($Action -eq "Setup" -or $Action -eq "Repair") {
    Write-GroupHeader "5. 执行 $Action"
    $h = if ($ProxyHost) { $ProxyHost } elseif ($upstream) { $upstream.Host } else { "127.0.0.1" }
    $p = if ($ProxyPort -gt 0) { $ProxyPort } elseif ($upstream) { $upstream.Port } else { 7890 }
    $t = if ($ProxyType) { $ProxyType } elseif ($upstream) { $upstream.Type } else { "socks5" }

    if ($Action -eq "Setup") {
        foreach ($cfg in @((Join-Path $script:DesktopDir "config.json"), (Join-Path $script:CliDir "config.json"))) {
            if (Write-ProxyConfigFile $cfg $h $p $t) {
                Record-Check Pass "CONFIG_SYNC" "$cfg -> ${t}://${h}:${p}"
            }
        }
    }

    if ($EnableNativeHook) {
        $exe = Join-Path $script:DesktopDir "CodexNativeHook.exe"
        $argsList = @("--enable", "--silent")
        if ($targets.DesktopMsix -and $targets.DesktopMsix.PackageFullName) {
            $argsList += @("--package", $targets.DesktopMsix.PackageFullName)
        }
        $ec = Invoke-NativeHookBinary $exe $argsList -AllowUac
        if ($ec -eq 0) {
            Record-Check Pass "NATIVE_HOOK_ON" "已启用 MSIX 原生快捷方式挂钩"
            if ($RegisterLogonSync) { Ensure-LogonSyncTask $exe }
        } else {
            Record-Check Fail "NATIVE_HOOK_ERR" "启用原生挂钩失败 (exit=$ec)"
        }
    }

    if ($DeployCliSideload -or $Action -eq "Repair") {
        $dstDir = if ($InstallDir) { $InstallDir } elseif ($targets.CliBinaries.Count -gt 0) { Split-Path -Parent $targets.CliBinaries[0] } else { "" }
        if (-not $dstDir -or -not (Test-Path -LiteralPath $dstDir)) {
            Record-Check Fail "CLI_NO_TARGET" "未找到目标 codex.exe 目录"
        } elseif ($dstDir -match '\\WindowsApps(\\|$)') {
            Record-Check Fail "CLI_READONLY" "WindowsApps 只读目录不可侧载，请使用 cli\codex-proxy.exe"
        } else {
            $ok = $Yes
            if (-not $ok -and -not $Json) {
                $ans = Read-Host "确认将 userenv.dll + codex_proxy.dll 部署到 $dstDir ? (y/N)"
                $ok = ($ans -match '^(y|yes)$')
            }
            if ($ok) {
                Copy-Item (Join-Path $script:CliDir "userenv.dll") (Join-Path $dstDir "userenv.dll") -Force
                Copy-Item (Join-Path $script:CliDir "codex_proxy.dll") (Join-Path $dstDir "codex_proxy.dll") -Force
                $dstCfg = Join-Path $dstDir "config.json"
                if ($OverwriteConfig -or -not (Test-Path -LiteralPath $dstCfg)) {
                    Copy-Item (Join-Path $script:CliDir "config.json") $dstCfg -Force
                }
                Record-Check Pass "CLI_SIDELOAD_OK" "已部署到 $dstDir"
            }
        }
    }
}

if ($Action -eq "EnableNativeHook") {
    Write-GroupHeader "5. 启用原生 MSIX 挂钩"
    if ($upstream -or $ProxyPort -gt 0) {
        $h = if ($ProxyHost) { $ProxyHost } else { $upstream.Host }
        $p = if ($ProxyPort -gt 0) { $ProxyPort } else { $upstream.Port }
        $t = if ($ProxyType) { $ProxyType } else { $upstream.Type }
        if ($h -and $p -gt 0 -and $t) {
            Write-ProxyConfigFile (Join-Path $script:DesktopDir "config.json") $h $p $t | Out-Null
        }
    }
    $exe = Join-Path $script:DesktopDir "CodexNativeHook.exe"
    $argsList = @("--enable", "--silent")
    if ($targets.DesktopMsix -and $targets.DesktopMsix.PackageFullName) {
        $argsList += @("--package", $targets.DesktopMsix.PackageFullName)
    }
    $ec = Invoke-NativeHookBinary $exe $argsList -AllowUac
    if ($ec -eq 0) {
        Record-Check Pass "NATIVE_HOOK_ON" "原生快捷方式挂钩已启用"
        if ($RegisterLogonSync) { Ensure-LogonSyncTask $exe }
        if (Get-Process -Name "ChatGPT" -ErrorAction SilentlyContinue) {
            Record-Check Info "RESTART_APP" "检测到 Codex Desktop 正在运行，请完全退出后重新打开使挂钩生效"
        }
    } else {
        Record-Check Fail "NATIVE_HOOK_ERR" "启用失败 (exit=$ec)"
    }
}

if ($Action -eq "DisableNativeHook") {
    Write-GroupHeader "5. 关闭原生 MSIX 挂钩"
    $exe = Join-Path $script:DesktopDir "CodexNativeHook.exe"
    $argsList = @("--disable", "--silent")
    if ($targets.DesktopMsix -and $targets.DesktopMsix.PackageFullName) {
        $argsList += @("--package", $targets.DesktopMsix.PackageFullName)
    }
    $ec = Invoke-NativeHookBinary $exe $argsList -AllowUac
    if ($ec -eq 0) {
        Record-Check Pass "NATIVE_HOOK_OFF" "已关闭原生 MSIX 挂钩"
        Remove-LogonSyncTask
    } else {
        Record-Check Fail "NATIVE_HOOK_ERR" "关闭失败 (exit=$ec)"
    }
}

if ($Action -eq "SyncNativeHook") {
    Write-GroupHeader "5. 同步原生 MSIX 挂钩"
    $ec = Invoke-NativeHookBinary (Join-Path $script:DesktopDir "CodexNativeHook.exe") @("--sync", "--silent") -AllowUac
    if ($ec -eq 0) { Record-Check Pass "NATIVE_HOOK_SYNCED" "已重新注册并刷新当前版本原生挂钩（重启或更新后均生效）" }
    else { Record-Check Fail "NATIVE_HOOK_SYNC_ERR" "同步失败 (exit=$ec)" }
}

if ($Action -eq "Uninstall") {
    Write-GroupHeader "5. 卸载 CLI 侧载补丁"
    $dstDir = if ($InstallDir) { $InstallDir } elseif ($targets.CliBinaries.Count -gt 0) { Split-Path -Parent $targets.CliBinaries[0] } else { "" }
    if ($dstDir -and (Test-Path -LiteralPath $dstDir)) {
        $rmList = @("userenv.dll", "codex_proxy.dll")
        if ($Purge) { $rmList += "config.json" }
        foreach ($f in $rmList) {
            $fp = Join-Path $dstDir $f
            if (Test-Path -LiteralPath $fp) {
                Remove-Item -LiteralPath $fp -Force
                Record-Check Pass "UNINSTALLED" "已移除 $fp"
            }
        }
    } else {
        Record-Check Info "UNINSTALL_NONE" "未发现需清理的 CLI 目录"
    }
}

if ($Json) {
    [pscustomobject]@{
        action   = $Action
        targets  = $targets
        upstream = $upstream
        checks   = $script:Report
    } | ConvertTo-Json -Depth 6
}
