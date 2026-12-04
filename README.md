# GoPacket

This library provides packet decoding capabilities for Go.
See [godoc](https://godoc.org/github.com/kubeshark/gopacket) for more details.

[![Build Status](https://travis-ci.org/google/gopacket.svg?branch=master)](https://travis-ci.org/google/gopacket)
[![GoDoc](https://godoc.org/github.com/kubeshark/gopacket?status.svg)](https://godoc.org/github.com/kubeshark/gopacket)

Minimum Go version required is 1.5 except for pcapgo/EthernetHandle, afpacket, and bsdbpf which need at least 1.9 due to x/sys/unix dependencies.

Originally forked from the gopcap project written by Andreas
Krennmair <ak@synflood.at> (http://github.com/akrennmair/gopcap).

## Selective TCP flushing

`reassembly.Assembler.FlushWithOptionsIf` applies flush and close thresholds only
to streams accepted by its predicate. Excluded streams remain unchanged; a nil
predicate behaves like `FlushWithOptions`. Callers must serialize assembler access,
and predicates must not call back into the assembler.

The public-API contract tests run with `go test -race ./integration/reassembly`.

Out-of-order empty FIN/RST segments retain their terminal boundary. Flushing a
missing suffix reports its sequence gap even when no payload follows; a late
segment that fills the hole instead delivers the captured bytes and closes the
direction without reporting a gap.
Terminal markers covered by already queued payload do not replace that payload
or consume another buffering page. A contained retransmission ending at the
queued page boundary preserves its FIN/RST boundary. Empty terminal segments at
that boundary reuse the payload page, regardless of arrival order. Delivery stops
at the terminal boundary and releases any later queued pages. Late segments that
cross a queued terminal boundary are truncated there without moving the boundary,
including when the terminal-bearing payload page spans sequence-number rollover.
Reused buffering pages clear their terminal state before carrying another segment,
including intermediate pages of a multi-page payload.

The deterministic pooled-page regressions run separately from the legacy tests:

```sh
go test -race reassembly/memory.go reassembly/tcpassembly.go reassembly/tcpcheck.go reassembly/page_reuse_test.go
```
