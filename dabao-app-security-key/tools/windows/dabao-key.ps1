# Sends one command to the Dabao security key over its USB serial port and prints the reply.
# Usage: pwsh -File dabao-key.ps1 -Cmd status        (also: ver, log, reboot)
# Uses only Windows' built-in serial support; nothing to install.
#
# Windows doesn't let ordinary programs open a FIDO device, so this serial console is the only
# way to look at the key from a script. It can't make the key sign anything.
param([Parameter(Mandatory)][string]$Cmd, [int]$TimeoutS = 10, [string]$Port)

if (-not $Port) {
    $dev = Get-PnpDevice -PresentOnly -Class Ports -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like 'USB\VID_1D50&PID_6197*' } | Select-Object -First 1
    if (-not $dev -or $dev.FriendlyName -notmatch '\((COM\d+)\)') {
        Write-Host 'No serial port from the board. Is it plugged in and running the security key firmware?' -ForegroundColor Red
        exit 1
    }
    $Port = $Matches[1]
}
$p = New-Object System.IO.Ports.SerialPort $Port, 115200, 'None', 8, 'One'
$p.DtrEnable = $true; $p.RtsEnable = $true; $p.ReadTimeout = 500; $p.WriteTimeout = 2000
$p.Open()
try {
    Start-Sleep -Milliseconds 300
    $p.DiscardInBuffer()
    $p.Write("$Cmd`n")
    $deadline = (Get-Date).AddSeconds($TimeoutS)
    $buf = ''
    $done = $false
    while (-not $done -and (Get-Date) -lt $deadline) {
        try { $buf += $p.ReadExisting() } catch { }
        while ($buf -match "^(.*?)\r?\n") {
            $line = $Matches[1]; $buf = $buf.Substring($Matches[0].Length)
            if ($line -match 'KEY (.*)$') {
                if ($Matches[1] -eq 'done') { $done = $true } else { Write-Output $Matches[1] }
            }
        }
        if (-not $done) { Start-Sleep -Milliseconds 50 }
    }
    if (-not $done) { Write-Output 'NO_DONE (timed out waiting for the reply to finish)' }
} finally { try { $p.Close() } catch { } }
