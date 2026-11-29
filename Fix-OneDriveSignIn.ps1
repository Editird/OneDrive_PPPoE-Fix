<#
.SYNOPSIS
  一鍵修復 OneDrive 商務帳號（藍色雲）無限轉圈 / 2606 / 0x8004E4C3 / 0xCAA70004。
  不會取消連結或登出任何帳號，也不會執行 OneDrive /reset。

.DESCRIPTION
  依序嘗試，每一步做完就驗證，好了就停：
    階段 0  診斷（只讀）
    階段 1  不斷網的修復：清 OneAuth「不可復原失敗」旗標、關閉 WinINET 自動偵測 proxy、清 DNS、重啟 OneDrive
    階段 2  若 AAD broker 仍回 0xCAA70004 且正在用 PPPoE：重撥 PPPoE（斷線約 3~10 秒），再重啟 OneDrive
  所有修改前的值都備份在 .\backup\<時間>\，紀錄在 .\logs\。

.PARAMETER CheckOnly  只診斷，不修改任何東西
.PARAMETER Yes        階段 2 重撥 PPPoE 時不詢問
.PARAMETER Force      即使診斷看起來正常也執行修復
.PARAMETER NoRedial   絕不重撥 PPPoE
#>
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Yes, [switch]$Force, [switch]$NoRedial)

$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

# ---------- 自我提權（重撥 SYSTEM 撥的 PPPoE 需要系統管理員） ----------
$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $CheckOnly) {
    $argList = @('-NoExit','-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`"")
    foreach ($s in 'Yes','Force','NoRedial') { if ((Get-Variable $s).Value) { $argList += "-$s" } }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    return
}

$Root     = $PSScriptRoot
$Stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$LogDir   = Join-Path $Root 'logs'
$BakDir   = Join-Path $Root "backup\$Stamp"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$LogFile  = Join-Path $LogDir "$Stamp.log"
$OdExe    = @("$env:ProgramFiles\Microsoft OneDrive\OneDrive.exe", "$env:LOCALAPPDATA\Microsoft\OneDrive\OneDrive.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$OdKey    = 'HKCU:\Software\Microsoft\OneDrive'
$InetConn = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections'

function Log([string]$msg, [string]$color = 'Gray') {
    $line = "[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg
    Write-Host $line -ForegroundColor $color
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
}
function Ensure-BakDir { if (-not (Test-Path $BakDir)) { New-Item -ItemType Directory -Force -Path $BakDir | Out-Null } }

# ---------- 診斷工具 ----------
function Get-OdAccounts {
    Get-ChildItem "$OdKey\Accounts" -ErrorAction SilentlyContinue |
      Where-Object { $_.PSChildName -match '^(Business\d+|Personal)$' } |
      ForEach-Object {
        $o = Get-ItemProperty $_.PSPath
        if ($o.UserEmail) {
          [pscustomobject]@{
            Name   = $_.PSChildName
            Email  = $o.UserEmail
            Result = ('0x{0:X8}' -f [uint32]$o.LastSignInResult)
            Online = $o.GetOnlineStatus
          }
        }
      }
}
function Get-BrokerErrors([datetime]$since) {
    # 0xCAA70004 = AAD broker 送 token 請求時「The server or proxy was not found」
    @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-AAD/Operational'; Id = 1098; StartTime = $since } -ErrorAction SilentlyContinue |
      Where-Object { $_.Message -match '0xCAA70004' })
}
function Get-UnrecoverableFlags {
    $o = Get-ItemProperty $OdKey -ErrorAction SilentlyContinue
    @('OneAuthUnrecoverableFailureTimeStamp','OneAuthUnrecoverableFailureTag','ExpressSignInUnrecoverableFailureTimestamp') |
      Where-Object { $null -ne $o.$_ }
}
function Get-AutoDetectOn {
    $k = Get-Item $InetConn -ErrorAction SilentlyContinue
    if (-not $k) { return @() }
    @($k.GetValueNames() | Where-Object { $v = $k.GetValue($_); ($v -is [byte[]]) -and $v.Length -gt 8 -and ($v[8] -band 0x08) })
}
function Get-ActivePppoe {
    # 回傳目前已連線的寬頻 (PPPoE) 項目名稱
    $names = @()
    foreach ($pbk in "$env:ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk", "$env:APPDATA\Microsoft\Network\Connections\Pbk\rasphone.pbk") {
        if (-not (Test-Path $pbk)) { continue }
        $cur = $null
        foreach ($l in Get-Content $pbk) {
            if ($l -match '^\[(.+)\]$') { $cur = $matches[1] }
            elseif ($l -eq 'Type=5' -and $cur) { $names += $cur }
        }
    }
    $up = @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceAlias)
    $names | Select-Object -Unique | Where-Object { $up -contains $_ }
}
function Test-Aad {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration'
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}
function Show-State([string]$title) {
    Log "==== $title ====" 'Cyan'
    foreach ($a in Get-OdAccounts) {
        $c = if ($a.Result -eq '0x00000000') { 'Green' } else { 'Yellow' }
        Log ("  {0,-10} {1,-32} LastSignInResult={2} Status={3}" -f $a.Name, $a.Email, $a.Result, $a.Online) $c
    }
}

function Restart-OneDrive {
    if (-not $OdExe) { Log '找不到 OneDrive.exe' 'Red'; return }
    Log '重啟 OneDrive（不會登出帳號）'
    & $OdExe /shutdown 2>$null
    for ($i = 0; $i -lt 15 -and (Get-Process OneDrive -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    Get-Process OneDrive -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    # OneDrive 拒絕以系統管理員權限執行 → 交給 explorer 以一般權限啟動
    Start-Process explorer.exe -ArgumentList "`"$OdExe`""
    for ($i = 0; $i -lt 20 -and -not (Get-Process OneDrive -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
    if (-not (Get-Process OneDrive -ErrorAction SilentlyContinue)) { Log '  OneDrive 沒有自動啟動，請從開始功能表手動開啟。' 'Yellow' }
}

# 等待並判定：回傳 $true = 已恢復
function Wait-Healthy([datetime]$since, [int]$seconds = 90) {
    Log "觀察 $seconds 秒，看 AAD broker 是否還報錯..."
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep 10
        $errs = (Get-BrokerErrors $since).Count
        $biz  = @(Get-OdAccounts | Where-Object { $_.Name -like 'Business*' })
        $bad  = @($biz | Where-Object { $_.Result -ne '0x00000000' })
        if ($errs -gt 0) { Log "  仍有 $errs 筆 0xCAA70004" 'Yellow'; return $false }
        if ($biz.Count -gt 0 -and $bad.Count -eq 0 -and ((Get-Date) - $since).TotalSeconds -ge 45) { return $true }
    }
    return ((Get-BrokerErrors $since).Count -eq 0)
}

# ======================= 階段 0：診斷 =======================
Log "OneDrive 登入修復腳本  log=$LogFile" 'Cyan'
Show-State '目前狀態'
$recentErr = (Get-BrokerErrors (Get-Date).AddMinutes(-3)).Count
$flags     = @(Get-UnrecoverableFlags)
$autoOn    = @(Get-AutoDetectOn)
$pppoe     = @(Get-ActivePppoe)
$aadOk     = Test-Aad
$bizBad    = @(Get-OdAccounts | Where-Object { $_.Name -like 'Business*' -and $_.Result -ne '0x00000000' })

Log ("  最近 3 分鐘 AAD 0xCAA70004 次數 : {0}" -f $recentErr)
Log ("  OneAuth 不可復原失敗旗標       : {0}" -f ($(if ($flags) { $flags -join ', ' } else { '無' })))
Log ("  WinINET 自動偵測 proxy 開啟的項目: {0}" -f ($(if ($autoOn) { $autoOn -join ', ' } else { '無' })))
Log ("  使用中的 PPPoE                  : {0}" -f ($(if ($pppoe) { $pppoe -join ', ' } else { '無' })))
Log ("  一般程式連 login.microsoftonline : {0}" -f ($(if ($aadOk) { 'OK' } else { '失敗（整體網路有問題，非本腳本範圍）' })))

$problem = ($recentErr -gt 0) -or $flags -or $bizBad
if ($CheckOnly) { Log '只診斷模式，結束。'; return }
if (-not $problem -and -not $Force) { Log '看起來一切正常，不需修復。（要強制執行請加 -Force）' 'Green'; return }
if (-not $aadOk) { Log '電腦本身連不上 Microsoft 登入伺服器，請先確認網路。' 'Red' }

# ======================= 階段 1：不斷網 =======================
Log '==== 階段 1：不中斷網路的修復 ====' 'Cyan'
$o = Get-ItemProperty $OdKey -ErrorAction SilentlyContinue
if ($flags) {
    Ensure-BakDir
    $flags | ForEach-Object { "$_ = $($o.$_)" } | Set-Content (Join-Path $BakDir 'onedrive-flags.txt') -Encoding UTF8
    Remove-ItemProperty $OdKey -Name $flags -ErrorAction SilentlyContinue
    Log "  已清除 OneAuth 旗標：$($flags -join ', ')"
}
if ($autoOn) {
    Ensure-BakDir
    $k = Get-Item $InetConn
    foreach ($n in $autoOn) {
        $v = [byte[]]$k.GetValue($n)
        [IO.File]::WriteAllBytes((Join-Path $BakDir ("inet-{0}.bin" -f ($n -replace '[\\/:*?"<>|]', '_'))), $v)
        $v[8] = $v[8] -band 0xF7
        Set-ItemProperty $InetConn -Name $n -Value $v -Type Binary
    }
    Log "  已關閉自動偵測 proxy：$($autoOn -join ', ')"
}
ipconfig /flushdns | Out-Null; Log '  已清除 DNS 快取'

$t1 = Get-Date
Restart-OneDrive
if (Wait-Healthy $t1 90) {
    Show-State '修復完成（階段 1）'; Log '已恢復，未中斷網路。' 'Green'; return
}

# ======================= 階段 2：重撥 PPPoE =======================
if ($NoRedial -or -not $pppoe) {
    Log '階段 1 未解決，且沒有可重撥的 PPPoE（或指定了 -NoRedial）。' 'Yellow'
    Log '下一步可參考 Documents\OneDrive 帳號無限跳登入問題排查.md。' 'Yellow'
    Show-State '最終狀態'; return
}
$entry = $pppoe[0]
Log "==== 階段 2：重撥 PPPoE「$entry」（會斷線約 3~10 秒） ====" 'Cyan'
if (-not $Yes) {
    $ans = Read-Host '要重撥 PPPoE 嗎？進行中的下載/通話會中斷幾秒 (Y/n)'
    if ($ans -match '^[nN]') { Log '使用者取消。'; return }
}
rasdial "$entry" /disconnect | Out-Null
Start-Sleep 3
$ok = $false
for ($i = 1; $i -le 5 -and -not $ok; $i++) {
    $out = rasdial "$entry" 2>&1
    Start-Sleep 3
    $ok = [bool](Get-ActivePppoe | Where-Object { $_ -eq $entry })
    if (-not $ok) { Log "  第 $i 次撥號未成功：$(($out | Select-Object -Last 1))" 'Yellow'; Start-Sleep 5 }
}
if (-not $ok) {
    Log "PPPoE 自動重撥失敗！請到 設定 → 網路和網際網路 → 撥號 → $entry → 連線。" 'Red'
    try { Start-Process 'ms-settings:network-dialup' } catch {}
    return
}
Log "  PPPoE 已重新連線" 'Green'
ipconfig /flushdns | Out-Null
$t2 = Get-Date
Restart-OneDrive
if (Wait-Healthy $t2 120) {
    Show-State '修復完成（階段 2）'; Log '已恢復。' 'Green'
} else {
    Show-State '最終狀態'
    Log '重撥後仍失敗，問題可能不同於以往；請保留此 log 再進一步排查。' 'Red'
}
