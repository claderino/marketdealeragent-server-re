# MarketAgent — dealer-mode reconstruction (`MarketDealerAgent`)

## What the original is

`D:\service\MarketDealerAgent\bin\MarketAgent.exe` is NCSoft's Blade&Soul market **agent**
daemon (x64, VS2010 CRT, version 0.0.210.380). The byte-identical EXE is also installed as
`MarketReaderAgent`; only `marketagent.config.xml` differs: dealer uses `service-mode=1`,
world port 20600, internal 20601, manage 30600, agent-id 11030; reader uses `service-mode=2`,
world 20700, agent-id 11031.

In dealer mode the daemon:

1. listens for game worlds on `world-port` and validates a `"hhhhih"` hello
   (service version 20, economy-common 10, wid/IP/port from `gamed-list.config.xml`);
2. opens three outgoing peer channels and performs their hellos **in order** —
   cachegate (`hhhh` = 1,4,10,agent-id), postoffice (`hhhhhQ` = 1,15,0,10,agent-id,byte 0)
   and marketdealer (`hhhhhQ` = 1,14,8,10,agent-id,byte 1);
3. decomposes the 13 transaction-job requests (cmds 13,16,…,49), replaces the world
   game-tid with a time-based service id, sends the request to `MarketDealerDaemon`, and
   later reports the original game-tid (plus a job-specific field for cmd 13) back to the
   world; dealer failure reasons are reported as reason 1.

`proxy-enable=no` in production; the internal/manage/proxy ports are not bound.

## How it was reverse engineered

* The EXE is packed (`.text`/`.rdata` raw size 0). The sibling `marketreaderagent` already
  produced a read-only memory snapshot, rebuilt PE, Ghidra decompilation (1,095 functions)
  and RE notes; because the binary hashes are identical, its analysis applies verbatim here.
* The dealer-specific behaviour was recovered by **differential testing** against a private
  copy of the original on test ports with fake peers: peer hello bytes, log file/line/tag
  strings, job request transformation and reply formatting. Findings were fed back into the
  C++ source until all 20 scenarios matched byte-for-byte.
* Production `marketagent.config.xml` (SHA256 `1B0113FC…38FBADD1`) and `gamed-list.config.xml`
  (`C6E86826…4B58CD9`) were copied byte-identically into `release/`. `D:\service\` was only
  ever read; no production port, process or DB was touched.

## Layout

* `MarketAgent/src/BloodLib` — IOCP framework (sessions/ports, packets, logs, timers, consoles,
  crash handler), with dealer fixes: connect-record ordering, `Session::ConnectTo` connect
  line override, world close lines.
* `MarketAgent/src/MarketAgent` — `AgentConfig`, `MarketAgentDaemon` (CLI/version/title),
  `AgentApp` (peer hellos, world hello, job relay).
* `bsConsole_sv64/` — rebuilt window console DLL.
* `release/` — rebuilt `MarketAgent.exe`, `XmlReader_sv64.dll`, `bsConsole_sv64.dll`,
  `dbghelp.dll`, `csauth3.cfg` and the two byte-identical configs.
* `tests/e2e/` — `run_differential.ps1`, `fake_peers.py`, `dealer_client.py`,
  `compare_startup_logs.py`; `tests/orig_run` and `tests/our_run` are private test copies.

## Verification

See `analysis/verification.md` and `analysis/e2e_result.md`: `--version` byte-identical;
peer hello bytes byte-identical; 20/20 world scenarios byte-identical (hello success/rejections,
malformed request, job success/failure); startup logs identical for the first 116 records
(the remaining differences are worker-thread ids and the original's own nondeterministic
garbage logging). Both daemons bound only their private test world ports; production
dealer (port 20600, PID 26504) stayed alive throughout.

## Scope and limitations

* The 14 per-job C++ state machines are represented by one `PendingJob` map plus faithful
  wire transformation; all job *requests/replies* observed are handled, but exotic
  job-specific reply payloads beyond the tested set were not enumerated one-by-one.
* `proxy-enable=yes` is parsed but not opened (production disables it).
* The rebuilt `bsConsole_sv64.dll` is ABI-correct for the new framework; the original vendor
  DLL cannot be used with it. `release/` ships the DLL actually used in the passing tests.
* Job ids are time-based in both binaries and differ between runs by design.
