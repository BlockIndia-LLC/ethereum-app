# Two-board signing: carries the messages between two Dabao boards that each hold one share of a key.
# Nothing this script carries is secret; each board keeps its own share and asks for a touch.
# Usage:
#   pwsh -File tools\dabao-mpc.ps1 status                  what each plugged-in board holds
#   pwsh -File tools\dabao-mpc.ps1 keygen                  make a new shared key (touch each board once)
#   pwsh -File tools\dabao-mpc.ps1 sign -Message "text"    sign with both boards (touch each board once)
# Uses only Windows' built-in HID support; nothing to install.
param(
    [Parameter(Mandatory = $true, Position = 0)][ValidateSet('status', 'keygen', 'sign')][string]$Action,
    [string]$Message = 'Hello from two Dabao boards',
    [int]$TimeoutMs = 90000
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DabaoHid2 {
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

# ---- just enough CBOR: unsigned numbers, byte strings, text, lists, maps with number keys
function Head([int]$major, [int]$n) {
    $m = $major -shl 5
    if ($n -lt 24) { return , [byte[]]@($m -bor $n) }
    if ($n -lt 256) { return , [byte[]]@(($m -bor 24), $n) }
    return , [byte[]]@(($m -bor 25), ($n -shr 8), ($n -band 255))
}
function Bytes([byte[]]$b) { if (-not $b) { $b = [byte[]]@() }; return , [byte[]]((Head 2 $b.Length) + $b) }

function Request([int]$cmd, $arg, $parts) {
    $out = New-Object System.Collections.Generic.List[byte]
    $n = 1; if ($null -ne $arg) { $n++ }; if ($null -ne $parts) { $n++ }
    $out.AddRange([byte[]](Head 5 $n)); $out.Add(1); $out.AddRange([byte[]](Head 0 $cmd))
    if ($null -ne $arg) {
        $out.Add(2)
        if ($arg -is [int]) { $out.AddRange([byte[]](Head 0 $arg)) } else { $out.AddRange([byte[]](Bytes $arg)) }
    }
    if ($null -ne $parts) {
        $out.Add(3); $out.AddRange([byte[]](Head 4 $parts.Count))
        foreach ($p in $parts) { $out.AddRange([byte[]](Bytes $p)) }
    }
    return , [byte[]](@(2) + $out.ToArray())
}

function Parse([byte[]]$m) {
    $script:pos = 0
    function Num([byte[]]$m) {
        $info = $m[$script:pos] -band 31; $script:pos++
        if ($info -lt 24) { return $info }
        if ($info -eq 24) { $v = $m[$script:pos]; $script:pos++; return [int]$v }
        if ($info -eq 25) { $v = ($m[$script:pos] -shl 8) -bor $m[$script:pos + 1]; $script:pos += 2; return [int]$v }
        throw "unexpected CBOR number size"
    }
    $major = $m[0] -shr 5
    if ($major -ne 5) { throw "the reply is not a CBOR map" }
    $count = Num $m
    $r = @{}
    for ($i = 0; $i -lt $count; $i++) {
        $key = Num $m
        $major = $m[$script:pos] -shr 5
        $n = Num $m
        if ($major -eq 0) { $r[$key] = $n }
        elseif ($major -eq 2) { $r[$key] = [byte[]]$m[$script:pos..($script:pos + $n - 1)]; if ($n -eq 0) { $r[$key] = [byte[]]@() }; $script:pos += $n }
        elseif ($major -eq 3) { $r[$key] = [Text.Encoding]::UTF8.GetString($m, $script:pos, $n); $script:pos += $n }
        else { throw "unexpected CBOR type $major in the reply" }
    }
    return $r
}

# ---- one request to one board
function Ask($board, [byte[]]$body) {
    $len = $body.Length
    $frame = [byte[]](@((($len -shr 24) -band 255), (($len -shr 16) -band 255), (($len -shr 8) -band 255), ($len -band 255)) + $body)
    $fs = $board.Stream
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
        if (-not $task.Wait($TimeoutMs)) { throw "board $($board.Name) did not reply in time" }
        $part = New-Object byte[] 64; [Array]::Copy($rep, 1, $part, 0, 64); $buf.AddRange($part)
        if ($need -lt 0 -and $buf.Count -ge 4) { $need = ($buf[0] -shl 24) -bor ($buf[1] -shl 16) -bor ($buf[2] -shl 8) -bor $buf[3] }
    }
    return Parse ([byte[]]$buf.GetRange(5, $need - 1).ToArray())
}

# A step that must succeed; returns the reply's bytes. Prints how long the board took.
function Step($board, [string]$what, [int]$cmd, $arg, $parts, [string]$touch) {
    if ($touch) { Write-Host ">>> TOUCH BOARD $($board.Name) NOW ($touch)" -ForegroundColor Yellow }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Ask $board (Request $cmd $arg $parts)
    $ms = $sw.ElapsedMilliseconds
    if ($r[1] -ne 0) { throw "board $($board.Name), ${what}: error $($r[1]) $($r[6])" }
    Write-Host ("board {0}  {1,-22} {2,6} ms  {3} bytes" -f $board.Name, $what, $ms, $r[8].Length)
    return , $r[8]
}

$devs = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'HID\VID_1D50&PID_6197*' } | Sort-Object InstanceId)
if ($devs.Count -eq 0) { Write-Output "ERROR no Dabao board found (plugged in, and running the two-party signer?)"; exit 1 }
$boards = @()
$names = 'A', 'B', 'C', 'D'
for ($i = 0; $i -lt $devs.Count; $i++) {
    $path = '\\?\' + ($devs[$i].InstanceId -replace '\\', '#') + '#{4d1e55b2-f16f-11cf-88cb-001111000030}'
    $boards += [pscustomobject]@{ Name = $names[$i]; Id = $devs[$i].InstanceId; Stream = [DabaoHid2]::Open($path); Share = 0; Key = $null }
}

try {
    foreach ($b in $boards) {
        $r = Ask $b (Request 16 $null $null)
        if ($r[6] -match 'holds share (\d)') { $b.Share = [int]$Matches[1]; $b.Key = $r[8] }
        $ver = (Ask $b ([byte[]]@(2, 0xa1, 1, 2)))[5]
        Write-Output ("board {0}  version {1}  {2}  {3}" -f $b.Name, $ver, $r[6], $b.Id)
        if ($b.Key) { Write-Output ("         shared public key " + (Hex $b.Key)) }
    }
    if ($Action -eq 'status') { exit 0 }
    if ($boards.Count -ne 2) { Write-Output "ERROR this needs exactly two boards plugged in; found $($boards.Count)"; exit 1 }

    if ($Action -eq 'keygen') {
        $a = $boards[0]; $b = $boards[1]
        $a1 = Step $a 'keygen step 1' 17 1 $null
        $b1 = Step $b 'keygen step 1' 17 2 $null
        $a2 = Step $a 'keygen step 2' 18 $b1 $null
        $b2 = Step $b 'keygen step 2' 18 $a1 $null
        $ka = Step $a 'keygen step 3 + store' 19 $b2 $null 'store its share of the new key'
        $kb = Step $b 'keygen step 3 + store' 19 $a2 $null 'store its share of the new key'
        if ((Hex $ka) -ne (Hex $kb)) { Write-Output "ERROR the two boards disagree about the shared key"; exit 1 }
        Write-Output ("SHARED_PUBLIC_KEY " + (Hex $ka))
        Write-Output "Each board now holds one share. The whole key was never in one place."
        exit 0
    }

    # sign: the board holding share 1 goes first, because that is how the package is put together
    $a = $boards | Where-Object Share -eq 1; $b = $boards | Where-Object Share -eq 2
    if (-not $a -or -not $b) { Write-Output "ERROR the two boards don't hold share 1 and share 2 of a key: run keygen first"; exit 1 }
    if ((Hex $a.Key) -ne (Hex $b.Key)) { Write-Output "ERROR the two boards hold shares of different keys"; exit 1 }
    $msg = [Text.Encoding]::UTF8.GetBytes($Message)
    $ca = Step $a 'sign step 1' 20 $msg $null 'approve signing'
    $cb = Step $b 'sign step 1' 20 $msg $null 'approve signing'
    $pkg = Step $a 'build package' 22 $msg @($ca, $cb)
    $sa = Step $a 'sign step 2' 21 $pkg $null
    $sb = Step $b 'sign step 2' 21 $pkg $null
    $sig = Step $b 'combine + verify' 23 $pkg @($sa, $sb)
    Write-Output ("MESSAGE_HEX " + (Hex $msg))
    Write-Output ("PUBLIC_KEY_XONLY " + (Hex $a.Key).Substring(2))
    Write-Output ("SIGNATURE " + (Hex $sig))
} catch {
    Write-Output "ERROR $($_.Exception.Message)"; exit 1
} finally { foreach ($b in $boards) { $b.Stream.Close() } }
