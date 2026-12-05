# Threshold signing: carries the messages between the parties that each hold one share of a key.
# A party is a Dabao board on USB, or (for tests) a software party running in the codespace.
# The one secret message of key setup is encrypted between the parties; this script can't read it.
# Usage:
#   pwsh -File tools\dabao-mpc.ps1 status [-Cloud 1]                what each party holds
#   pwsh -File tools\dabao-mpc.ps1 keygen [-Cloud 1]                new shared key between all parties found (2 or 3)
#   pwsh -File tools\dabao-mpc.ps1 sign -Message "text" [-Signers A,B] [-Cloud 1]
# Boards are named A, B in the order Windows lists them; software parties are S, S2, S3.
# Uses only Windows' built-in HID support; nothing to install.
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet('status', 'keygen', 'sign')][string]$Action,
    [string]$Message = 'Hello from two Dabao boards',
    [string[]]$Signers,
    [int]$Cloud = 0,
    [switch]$NoBoards,
    [string]$Codespace = 'baochip-workshop-qvpxvq7vgv2rj5',
    [int]$TimeoutMs = 90000
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DabaoHid3 {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    public static FileStream Open(string path) {
        var h = CreateFile(path, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("CreateFile failed, win32 error " + Marshal.GetLastWin32Error());
        return new FileStream(h, FileAccess.ReadWrite, 65, false);
    }
}
"@

function Hex([byte[]]$b) { if (-not $b) { return '' }; ($b | ForEach-Object { $_.ToString('x2') }) -join '' }
function Unhex([string]$h) { $o = [byte[]]::new($h.Length / 2); for ($i = 0; $i -lt $o.Length; $i++) { $o[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }; return , $o }
# "party number, then bytes": how parts are labelled in requests and replies
function Tag([int]$id, [byte[]]$body) { return , [byte[]](@([byte]$id) + $body) }
function Untag([byte[]]$part) { $o = [byte[]]::new($part.Length - 1); [Array]::Copy($part, 1, $o, 0, $o.Length); return , $o }

# ---- just enough CBOR: unsigned numbers, byte strings, text, lists of byte strings, maps with number keys
function Head([int]$major, [int]$n) {
    $m = $major -shl 5
    if ($n -lt 24) { return , [byte[]]@($m -bor $n) }
    if ($n -lt 256) { return , [byte[]]@(($m -bor 24), $n) }
    return , [byte[]]@(($m -bor 25), ($n -shr 8), ($n -band 255))
}
function Bytes([byte[]]$b) { if (-not $b) { $b = [byte[]]@() }; return , [byte[]]((Head 2 $b.Length) + $b) }

# The custom-CBOR request {1: command, 2: number or bytes, 3: [bytes], 4: number of parties}
function Request([int]$cmd, $arg, $parts, $total) {
    $out = New-Object System.Collections.Generic.List[byte]
    $n = 1; if ($null -ne $arg) { $n++ }; if ($null -ne $parts) { $n++ }; if ($null -ne $total) { $n++ }
    $out.AddRange([byte[]](Head 5 $n)); $out.Add(1); $out.AddRange([byte[]](Head 0 $cmd))
    if ($null -ne $arg) {
        $out.Add(2)
        if ($arg -is [int]) { $out.AddRange([byte[]](Head 0 $arg)) } else { $out.AddRange([byte[]](Bytes $arg)) }
    }
    if ($null -ne $parts) {
        $out.Add(3); $out.AddRange([byte[]](Head 4 $parts.Count))
        foreach ($p in $parts) { $out.AddRange([byte[]](Bytes $p)) }
    }
    if ($null -ne $total) { $out.Add(4); $out.AddRange([byte[]](Head 0 $total)) }
    return , $out.ToArray()
}

function Parse([byte[]]$m) {
    $script:pos = 0
    function Num([byte[]]$m) {
        $info = $m[$script:pos] -band 31; $script:pos++
        if ($info -lt 24) { return $info }
        if ($info -eq 24) { $v = $m[$script:pos]; $script:pos++; return [int]$v }
        if ($info -eq 25) { $v = ([int]$m[$script:pos] -shl 8) -bor [int]$m[$script:pos + 1]; $script:pos += 2; return [int]$v }
        throw "unexpected CBOR number size"
    }
    function Take([byte[]]$m, [int]$n) { $o = [byte[]]::new($n); [Array]::Copy($m, $script:pos, $o, 0, $n); $script:pos += $n; return , $o }
    if (($m[0] -shr 5) -ne 5) { throw "the reply is not a CBOR map" }
    $count = Num $m
    $r = @{}
    for ($i = 0; $i -lt $count; $i++) {
        $key = Num $m
        $major = $m[$script:pos] -shr 5
        $n = Num $m
        if ($major -eq 0) { $r[$key] = $n }
        elseif ($major -eq 2) { $r[$key] = Take $m $n }
        elseif ($major -eq 3) { $r[$key] = [Text.Encoding]::UTF8.GetString($m, $script:pos, $n); $script:pos += $n }
        elseif ($major -eq 4) {
            $items = New-Object System.Collections.ArrayList
            for ($j = 0; $j -lt $n; $j++) { $len = Num $m; [void]$items.Add((Take $m $len)) }
            $r[$key] = $items
        }
        else { throw "unexpected CBOR type $major in the reply" }
    }
    return $r
}

# ---- one request to one party
function Ask($party, [byte[]]$message) {
    if ($party.Kind -eq 'cloud') {
        $party.Proc.StandardInput.WriteLine((Hex $message)); $party.Proc.StandardInput.Flush()
        $task = $party.Proc.StandardOutput.ReadLineAsync()
        if (-not $task.Wait($TimeoutMs) -or $null -eq $task.Result) { throw "software party $($party.Name) did not reply" }
        return Parse (Unhex $task.Result.Trim())
    }
    $body = [byte[]](@([byte]2) + $message)
    $len = $body.Length
    $frame = [byte[]](@((($len -shr 24) -band 255), (($len -shr 16) -band 255), (($len -shr 8) -band 255), ($len -band 255)) + $body)
    $fs = $party.Stream
    for ($off = 0; $off -lt $frame.Length; $off += 64) {
        $rep = New-Object byte[] 65
        [Array]::Copy($frame, $off, $rep, 1, [Math]::Min(64, $frame.Length - $off))
        $fs.Write($rep, 0, 65); $fs.Flush()
    }
    $buf = New-Object System.Collections.Generic.List[byte]
    $need = -1
    while ($need -lt 0 -or $buf.Count -lt 4 + $need) {
        $rep = New-Object byte[] 65
        $task = $fs.ReadAsync($rep, 0, 65)
        if (-not $task.Wait($TimeoutMs)) { throw "board $($party.Name) did not reply in time" }
        $part = New-Object byte[] 64; [Array]::Copy($rep, 1, $part, 0, 64); $buf.AddRange($part)
        if ($need -lt 0 -and $buf.Count -ge 4) { $need = ([int]$buf[0] -shl 24) -bor ([int]$buf[1] -shl 16) -bor ([int]$buf[2] -shl 8) -bor [int]$buf[3] }
    }
    return Parse ([byte[]]$buf.GetRange(5, $need - 1).ToArray())
}

# A step that must succeed; returns the whole reply. Says how long the party took.
function Step($party, [string]$what, [byte[]]$request, [string]$touch) {
    if ($touch -and $party.Kind -eq 'board') { Write-Host ">>> TOUCH BOARD $($party.Name) NOW ($touch)" -ForegroundColor Yellow }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Ask $party $request
    $ms = $sw.ElapsedMilliseconds
    if ($r[1] -ne 0) { throw "$($party.Label), ${what}: error $($r[1]) $($r[6])" }
    Write-Host ("{0,-16} {1,-22} {2,6} ms" -f $party.Label, $what, $ms)
    return $r
}

$parties = @()
$names = 'A', 'B', 'C', 'D', 'E'
$devs = if ($NoBoards) { @() } else { @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'HID\VID_1D50&PID_6197*' } | Sort-Object InstanceId) }
foreach ($d in $devs) {
    $path = '\\?\' + ($d.InstanceId -replace '\\', '#') + '#{4d1e55b2-f16f-11cf-88cb-001111000030}'
    $name = $names[$parties.Count]
    $parties += [pscustomobject]@{ Name = $name; Label = "board $name"; Kind = 'board'; Where = $d.InstanceId; Stream = [DabaoHid3]::Open($path); Proc = $null; Share = 0; Of = 0; Key = $null; Check = '' }
}
for ($i = 0; $i -lt $Cloud; $i++) {
    # a software party keeps its name whatever boards are plugged in: its share file goes by that name
    $name = if ($i -eq 0) { 'S' } else { "S$($i + 1)" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'gh'
    $psi.Arguments = "codespace ssh -c $Codespace -- /workspaces/mpc-app/dabao-app-eth-burner/target/release/mpc-party /workspaces/mpc-app/party-$name.share"
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.UseShellExecute = $false
    $proc = [System.Diagnostics.Process]::Start($psi)
    $parties += [pscustomobject]@{ Name = $name; Label = "software $name"; Kind = 'cloud'; Where = "codespace file party-$name.share (test only, not protected)"; Stream = $null; Proc = $proc; Share = 0; Of = 0; Key = $null; Check = '' }
}
if ($parties.Count -eq 0) { Write-Output "ERROR no party found (boards plugged in and running the signer? or -Cloud 1)"; exit 1 }

function Refresh {
    foreach ($p in $parties) {
        $r = Ask $p (Request 16 $null $null $null)
        $p.Share = 0; $p.Of = 0; $p.Key = $null; $p.Check = ''
        if ($r[6] -match 'holds share (\d) of (\d), setup check (\w+)') { $p.Share = [int]$Matches[1]; $p.Of = [int]$Matches[2]; $p.Check = $Matches[3]; $p.Key = $r[8] }
        $ver = (Ask $p ([byte[]]@(0xa1, 1, 2)))[5]
        Write-Output ("{0,-11} version {1}  {2}" -f $p.Label, $ver, $r[6])
        Write-Output ("            at {0}" -f $p.Where)
        if ($p.Key) { Write-Output ("            shared public key " + (Hex $p.Key)) }
    }
}

try {
    Refresh
    if ($Action -eq 'status') {
        $with = @($parties | Where-Object Share)
        if ($with.Count -gt 1) {
            $same = -not ($with | Where-Object { (Hex $_.Key) -ne (Hex $with[0].Key) -or $_.Check -ne $with[0].Check })
            if ($same) { Write-Output "SETUP_CHECK OK: these $($with.Count) parties hold shares of one key and saw the same setup" }
            else { Write-Output "SETUP_CHECK MISMATCH: these parties do not agree. Do not use this key." }
        }
        exit 0
    }

    if ($Action -eq 'keygen') {
        $n = $parties.Count
        if ($n -lt 2 -or $n -gt 3) { Write-Output "ERROR a key is split between 2 or 3 parties; found $n"; exit 1 }
        Write-Host "New key: any 2 of these $n parties will be able to sign."
        $pub = @(); $sealed = @()
        for ($i = 0; $i -lt $n; $i++) { $pub += , (Step $parties[$i] 'keygen step 1' (Request 17 ($i + 1) $null $n))[8] }
        for ($i = 0; $i -lt $n; $i++) {
            $others = @(); for ($j = 0; $j -lt $n; $j++) { if ($j -ne $i) { $others += , (Tag ($j + 1) $pub[$j]) } }
            $sealed += , (Step $parties[$i] 'keygen step 2' (Request 18 $null $others $null))[9]
        }
        $keys = @(); $checks = @()
        for ($i = 0; $i -lt $n; $i++) {
            $mine = @()
            for ($j = 0; $j -lt $n; $j++) {
                if ($j -eq $i) { continue }
                $part = $sealed[$j] | Where-Object { $_[0] -eq ($i + 1) }
                $mine += , (Tag ($j + 1) (Untag $part))
            }
            $r = Step $parties[$i] 'keygen step 3 + store' (Request 19 $null $mine $null) 'store its share of the new key'
            $keys += (Hex $r[8]); $checks += $r[6]
        }
        if (@($keys | Select-Object -Unique).Count -ne 1) { Write-Output "ERROR the parties disagree about the shared key"; exit 1 }
        if (@($checks | Select-Object -Unique).Count -ne 1) { Write-Output "ERROR the parties saw different setups ($($checks -join ' / ')). Do not use this key."; exit 1 }
        Write-Output ("SHARED_PUBLIC_KEY " + $keys[0])
        Write-Output ("SETUP_CHECK OK, all $n parties report: " + $checks[0])
        Write-Output "Each party now holds one share; any 2 of the $n can sign. The whole key was never in one place."
        exit 0
    }

    # sign: two parties that hold shares of the same key
    if (-not $Signers) { $Signers = @($parties | Where-Object Share | Select-Object -First 2 | ForEach-Object Name) }
    $Signers = @($Signers | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ })
    $who = @($Signers | ForEach-Object { $name = $_; $parties | Where-Object Name -eq $name })
    if ($who.Count -ne 2 -or $Signers.Count -ne 2) { Write-Output "ERROR signing takes two of the parties listed above, e.g. -Signers A,B"; exit 1 }
    if (-not $who[0].Share -or -not $who[1].Share) { Write-Output "ERROR both signers must hold a share: run keygen first"; exit 1 }
    if ((Hex $who[0].Key) -ne (Hex $who[1].Key) -or $who[0].Check -ne $who[1].Check) { Write-Output "ERROR the two signers hold shares of different keys"; exit 1 }
    Write-Host "Signing with $($who[0].Label) (share $($who[0].Share)) and $($who[1].Label) (share $($who[1].Share)) of $($who[0].Of)."
    $msg = [Text.Encoding]::UTF8.GetBytes($Message)
    $commit = @(); foreach ($p in $who) { $commit += , (Tag $p.Share (Step $p 'sign step 1' (Request 20 $msg $null $null) 'approve signing')[8]) }
    $pkg = (Step $who[0] 'build package' (Request 22 $msg $commit $null))[8]
    $shares = @(); foreach ($p in $who) { $shares += , (Tag $p.Share (Step $p 'sign step 2' (Request 21 $pkg $null $null))[8]) }
    $sig = (Step $who[1] 'combine + verify' (Request 23 $pkg $shares $null))[8]
    $xonly = (Hex $who[0].Key).Substring(2)
    Write-Output ("MESSAGE_HEX " + (Hex $msg))
    Write-Output ("PUBLIC_KEY_XONLY " + $xonly)
    Write-Output ("SIGNATURE " + (Hex $sig))
    $verify = Join-Path $PSScriptRoot 'bip340-verify.ps1'
    if (Test-Path $verify) { Write-Output ("INDEPENDENT_CHECK " + (& pwsh -NoProfile -File $verify -PublicKey $xonly -MessageHex (Hex $msg) -Signature (Hex $sig))) }
} catch {
    Write-Output "ERROR $($_.Exception.Message)"; exit 1
} finally {
    foreach ($p in $parties) {
        if ($p.Stream) { $p.Stream.Close() }
        if ($p.Proc) { try { $p.Proc.StandardInput.Close(); if (-not $p.Proc.WaitForExit(3000)) { $p.Proc.Kill() } } catch { } }
    }
}
