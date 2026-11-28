# SUGGESTIONS — dealer-mode `MarketAgent` (lessons from `marketdealeragent/`)

Read `C:\serverside_re\SUGGESTIONS.md` (ranking playbook) and
`C:\serverside_re\marketreaderagent\SUGGESTIONS.md` first. Add the following dealer-specific
lessons:

1. **Check whether the EXE is shared.** `MarketDealerAgent` and `MarketReaderAgent` ship the
   byte-identical `MarketAgent.exe`. A sibling's source can be reused wholesale, but its
   `service-mode=2` branch is only half the binary — always run a dealer-mode differential.
2. **Peer hello versions are not the `--version` banner order.** Dealer sends cachegate
   `hhhh`=1,4,10,agent-id; postoffice `hhhhhQ`=1,15,0,10,agent-id,0; marketdealer
   `hhhhhQ`=1,14,8,10,agent-id,1. `Q` is a **one-byte** field in this build's mini-language.
   The reader-mode constants (3/1/8/11) are wrong in dealer mode; they are visible in the
   fake peer's raw recv log and in the original's `PostOfficeChannel.cpp,188` /
   `MarketDealerChannel.cpp,210` records.
3. **Peer initialization is serialized.** The original opens/helloes cachegate, then
   postoffice, then marketdealer, then the world port. Wait for each cmd=2 ack before
   opening the next port, or the log order (and thus line-by-line comparison) diverges.
4. **Job wire bodies are transformed.** For cmds 13…49 the agent replaces the world's
   8-byte game-tid with a generated service id when sending to marketdealer, and sends the
   original game-tid (plus a job-specific field for cmd 13) back to the world. Verbatim
   forwarding is wrong. Note `PacketBuffer::size` includes the size word *and* the command;
   `SendRawFields` expects `2 + body_len` bytes starting at the command.
5. **Failure reasons collapse.** For the tested jobs any dealer failure reason 1…10 is
   reported to the world as reason 1. A generic mapping guess based on other modules is wrong.
6. **Decompose before forwarding.** A malformed job request is logged
   (`MarketServicePacketHandler.cpp,373`) and dropped with no reply; forwarding the raw bytes
   produces a bogus dealer request. `s` string prefixes are UTF-16 **character** counts, not
   byte counts — using bytes made a valid cmd 13 request look corrupt.
7. **Version line gotcha.** The sibling source prints
   `MarketAgent service 0.0.210.359 / PlatformBinary server 0.0.210.380`; the original
   prints them the other way round. Always compare `--version` output byte-for-byte rather
   than trusting an earlier module's claim.
8. **Log record placement matters.** Connect records must be written before `ConnectEx`
   posts; on loopback the IOCP completion can otherwise overtake them. Channel `connect`
   lines differ per peer (cachegate 153, postoffice 47, marketdealer 44); hello-ok records
   are `CacheGatePacketHandler.cpp,40`, `PostOfficePacketHandler.cpp,38`,
   `MarketDealerPacketHandler.cpp,32`.
9. **Keep the test peers alive.** A fake peer that closes after a 1-second recv timeout makes
   the daemon reconnect every 5 seconds and pollutes the log; hold the socket open.
10. **Release folder must self-locate.** Ship the byte-identical production config with
    absolute `D:\Service\MarketDealerAgent\` paths and the matching DLL set; only the EXE is
    rebuilt.

Deliverables: `SUMMARY.md`, `analysis/verification.md`, `analysis/e2e_result.md`,
`release/` (EXE + DLLs + configs), and a pushed GitHub repo.

## General reusable techniques for the next sibling

The shared playbook `C:\serverside_re\SUGGESTIONS.md` now ends with a section titled
"General techniques from the marketdealeragent module (reuse checklist)". Start there before
unpacking a sibling EXE. It covers: hashing binaries across installs to reuse an identical
sibling's RE work; not trusting a sibling's verification claims; private-copy differential
harnesses with connection-holding fake peers; wire-field traps (`Q`/`c` are u8, `s` prefixes
are UTF-16 character counts, `PacketBuffer::size` includes the size word and command); log
fidelity and async-connect ordering; i64 varargs; double-click window capture with
`PrintWindow`; and the full verification/delivery/safety checklist.
