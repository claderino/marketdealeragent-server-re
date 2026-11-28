# Dealer-mode differential test: original vs reconstruction, isolated ports, fake peers.
# Never touches production ports, DBs or processes.
$ErrorActionPreference = 'Stop'
$root = 'C:\serverside_re\marketdealeragent'
$py = 'python'
$client = "$root\tests\e2e\dealer_client.py"
$peers = "$root\tests\e2e\fake_peers.py"

function RunOne($tag, $port) {
    $dir = "$root\tests\$($tag)_run"
    $out = "$root\tests\e2e"
    $peerLog = "$out\peers_$tag.log"
    if (Test-Path $peerLog) { Remove-Item $peerLog }
    $exedir = Get-Location

    $peerProc = Start-Process -FilePath $py -ArgumentList @($peers, $peerLog) `
        -WorkingDirectory $out -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$out\peers_$tag.stdout" -RedirectStandardError "$out\peers_$tag.stderr"
    Start-Sleep -Seconds 1

    $exe = "$dir\MarketAgent.exe"
    $daemon = Start-Process -FilePath $exe -ArgumentList @('--text', "--conf=$dir") `
        -WorkingDirectory $dir -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput "$out\stdout_$tag.log" -RedirectStandardError "$out\stderr_$tag.log"
    Start-Sleep -Seconds 3

    $results = @()
    $scenarios = @('hello','versionfail','ipfail','portfail','unknownwid','malformed13','job13','job16','job22','job49')
    $scenarios += @('r0','r1','r2','r3','r4','r5','r6','r7','r8','r9')
    foreach ($scenario in $scenarios) {
        try {
            $line = (& $py $client $port $scenario 2>&1) -join ' | '
        } catch {
            $line = "CLIENT ERROR: $($_.Exception.Message)"
        }
        $results += "$scenario : $line"
    }
    $results | Set-Content "$out\results_$tag.txt"

    $listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -eq $port } |
        Select-Object -First 1 LocalAddress, LocalPort, OwningProcess
    $listen | Format-Table -AutoSize | Out-String | Set-Content "$out\listen_$tag.txt"

    if (-not $daemon.HasExited) { Stop-Process -Id $daemon.Id -Force }
    Start-Sleep -Milliseconds 500
    if (-not $peerProc.HasExited) { Stop-Process -Id $peerProc.Id -Force }
    Write-Output "finished $tag (daemon pid $($daemon.Id), exit=$($daemon.ExitCode))"
}

RunOne 'orig' 23600
RunOne 'our' 23700
Write-Output '===== ORIG RESULTS ====='
Get-Content "$root\tests\e2e\results_orig.txt"
Write-Output '===== OUR RESULTS ====='
Get-Content "$root\tests\e2e\results_our.txt"
Write-Output '===== PEER HELLOS (orig) ====='
Get-Content "$root\tests\e2e\peers_orig.log"
Write-Output '===== PEER HELLOS (our) ====='
Get-Content "$root\tests\e2e\peers_our.log"
