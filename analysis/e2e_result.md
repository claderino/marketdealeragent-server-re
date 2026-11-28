# E2E result — dealer mode (2026-11-28)

Setup: original `MarketAgent.exe` copied to `tests\orig_run`, reconstruction in
`tests\our_run`; both `service-mode=1`, `worker-thread=1`, private paths and identical fake
peers (cachegate 21610, postoffice 21510, marketdealer 21310). World ports: original 23600,
reconstruction 23700.

Final run (`final_orig_results.txt` / `final_our_results.txt`): 20 scenarios,
`Compare-Object` difference count **0**.

```
hello        : hello reply 2
versionfail  : hello reply 3 0500
ipfail       : hello reply 3 0800
portfail     : hello reply 3 0900
unknownwid   : hello reply 3 0600
malformed13  : hello 2, job no reply (decompose fail logged)
job13        : job reply 14 3412000000000000 0102030405060708
job16        : job reply 17 3412000000000000
job22        : job reply 23 3412000000000000
job49        : job reply 50 3412000000000000
r0..r9       : job reply 18 3412000000000000 0100
```

Peer hello bytes captured by `fake_peers.py` are identical apart from the time-based service
id in job requests:

```
orig 21610 recv cmd=1 body=04000a00162b
orig 21510 recv cmd=1 body=0f0000000a00162b00
orig 21310 recv cmd=1 body=0e0008000a00162b01
our  21610 recv cmd=1 body=04000a00162b
our  21510 recv cmd=1 body=0f0000000a00162b00
our  21310 recv cmd=1 body=0e0008000a00162b01
```

Artifacts: `tests/e2e/run_differential.ps1`, `dealer_client.py`, `fake_peers.py`,
`compare_startup_logs.py`, `final_orig_results.txt`, `final_our_results.txt`,
`peers_orig.log`, `peers_our.log`, `listen_orig.txt`, `listen_our.txt`,
`orig_version.txt`, `our_version.txt`, per-run logs under `tests/*_run/log`.
