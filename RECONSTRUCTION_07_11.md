# Linux equivalents: 07–11

The guide companion files were not present in the supplied ZIP. These independent reconstructions replace the previously blocked Linux verification commands and are not the original lab code.

- 07: actual serial, threads, selectors, asyncio echo traffic at 8/32/64 concurrent clients. Server-process high-water RSS, dispatch throughput and client p95 send-to-EOF latency. All payloads are checked. RSS slope is an estimate, not kernel socket memory.
- 08: actual LT/ET readiness, drain to EAGAIN and slow-reader backpressure, with measured application queue.
- 09: minimal userspace TCP peer injected through a real TUN device, kernel receiver, verified SYN/ACK/FIN, sequence gaps, duplicates and delivered bytes.
- 10: existing C estimator plus measured RTO-triggered retransmission after deliberate ACK discard and three duplicate ACK-triggered recovery after omission of the first packet. These are controlled test cases, not a full TCP stack.
- 11: isolated Linux bridge/router, two clients, HTTP and ping, 8 kbit/s tc police counter, Wireshark captures. Linux equivalent only, not the original Cisco .pkt topology or CLI.

Experiments 01–06 checkpoint source/evidence hashes were verified before applying this targeted update. Only the dispatcher and new screenshot filters/fingerprints for 07–11 were changed. No completed screenshot, capture or log was overwritten by the installer. Their source hash metadata was migrated to reflect the changes outside their execution paths.

Local development: 07 & 08 workloads passed; packet checksum and Python syntax tests passed. Live TUN and router tests still require execution on Arch/Niri. Do not submit an experiment as complete until it passes the real run. No original missing companion file is claimed recovered.
