# Double-click (no-argument) 2-minute window-mode test, original vs reconstruction.
# Private test ports and fake peers only; production installs are never touched.
$ErrorActionPreference = 'Stop'
$root = 'C:\serverside_re\marketdealeragent'
$e2e = "$root\tests\e2e"
$peerLog = "$e2e\dc_peers.log"
if (Test-Path $peerLog) { Remove-Item $peerLog }
$peer = Start-Process -FilePath python -ArgumentList @("$e2e\fake_peers.py", $peerLog) `
    -WorkingDirectory $e2e -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput "$e2e\dc_peers.stdout" -RedirectStandardError "$e2e\dc_peers.stderr"
Start-Sleep -Seconds 1

function RunWindow($tag, $seconds) {
    $dir = "$root\tests\$($tag)_run"
    $logBefore = @(Get-ChildItem "$dir\log\*.log" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $proc = Start-Process -FilePath "$dir\MarketAgent.exe" -WorkingDirectory $dir `
        -PassThru -RedirectStandardOutput "$e2e\dc_stdout_$tag.log" `
        -RedirectStandardError "$e2e\dc_stderr_$tag.log"
    Write-Output "$tag started pid=$($proc.Id)"
    Start-Sleep -Seconds 10
    & python "$e2e\capture_window_pw.py" $proc.Id "$e2e\dc_window_${tag}_start.png"
    Start-Sleep -Seconds ($seconds - 10)
    & python "$e2e\capture_window_pw.py" $proc.Id "$e2e\dc_window_$tag.png"
    $newLog = Get-ChildItem "$dir\log\*.log" -ErrorAction SilentlyContinue |
        Where-Object { $logBefore -notcontains $_.Name } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newLog) { Copy-Item -Force $newLog.FullName "$e2e\dc_$tag.log"; Write-Output "$tag log: $($newLog.Name)" }
    else { Write-Output "$tag log: NONE" }
    Write-Output "$tag alive after $seconds s: $(-not $proc.HasExited)"
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    Start-Sleep -Seconds 2
}

RunWindow 'orig' 125
RunWindow 'our' 125
if (-not $peer.HasExited) { Stop-Process -Id $peer.Id -Force }
Write-Output 'DONE'
