# EVPN over SRv6: the edge

vtep4r carries Ethernet frames over SRv6 for EVPN, as bgp4r's
`docs/design/evpn-srv6.md` asks (approved 2026-12-04). This is that
spec's pull request 0: SRv6 bridge domains, their forwarding and API,
and the edge in vtep4rd that sends and reads the packets.

## What is on the wire

An IPv6 header, then the customer's frame:

```
| IPv6: source the PE, destination the far PE's SID, Next Header 143 | the frame |
```

- **Next Header 143 is Ethernet** (RFC 8986 section 10.1).
- **No SRH.** One segment needs none: "The push of the SRH MAY be
  omitted when the SRv6 Policy only contains one segment" (RFC 8986
  section 5.3, H.Encaps.L2).
- **The destination is a SID** the far PE gave: End.DT2U for a known
  MAC, End.DT2M for broadcast, multicast and unknown unicast (RFC 8986
  sections 4.11 and 4.12). bgp4rd learns them from the far PE's type 2
  and type 3 routes (RFC 9252 sections 6.2 and 6.3).

There is no codec here: the kernel writes and reads the IPv6 header.

## Why vtep4rd and not the kernel

Measured on Linux 7.0 (bgp4r `docs/design/evpn-srv6.md`, "Measured"):
`seg6local` refuses End.DT2U and End.DT2M, and nothing in the kernel
puts a frame from a port into SRv6. So vtep4rd does both ends:

- **Receive.** bgp4rd puts each of our SIDs in the kernel's local table,
  `ip -6 route replace local SID dev lo`. The kernel hands such a
  packet up, and one raw socket of protocol 143 reads it.
  `IPV6_RECVPKTINFO` says which SID it came to. A raw IPv6 socket
  answers the payload alone, which is the frame.
- **Send.** The same socket sends the frame to the far SID. The kernel
  puts the IPv6 header on and routes it by its route to the far
  locator, so a change in the core moves the traffic with nothing read
  here. The source address is set per packet with `IPV6_PKTINFO`: a
  raw socket bound to an address reads only packets to that address.
- **Too big.** The socket sets `IPV6_MTU_DISCOVER` to
  `IPV6_PMTUDISC_DO`, so a frame that does not fit is refused with
  `EMSGSIZE` and counted as the drop `too_big`. With the default, and
  with `IPV6_DONTFRAG`, the kernel fragmented it (measured).

## SRv6 bridge domains

```yaml
local: 10.255.0.1          # the VXLAN address; unused by SRv6
srv6:
  source: fc00:0:1::1      # the PE's IPv6 address, the source of what it sends
vnis:
  - vni: 100               # the local bridge domain's number; no VNI is on the wire
    ports: [eth2]
    mode: evpn
    encap: srv6
    sids: { unicast: 'fc00:0:1:e002::', bum: 'fc00:0:1:e003::' }   # or set later by vni.sids
```

- **Always `evpn` mode.** EVPN learns a remote MAC through the control
  plane (RFC 8986 section 4.11, the note on S03). `encap: srv6` with
  `mode: learn` is refused.
- **Two SIDs of its own**, End.DT2U (`unicast`) and End.DT2M (`bum`),
  which bgp4rd gives out and advertises. Each is an IPv6 address, kept
  in canonical text so two spellings are one SID. The two differ, and
  no other VNI has either.
- **The remote PE's SIDs.** `mac.add` takes `sid`, the End.DT2U SID of
  the PE's type 2 route; `vni.flood.add` takes `sid`, the End.DT2M SID
  of its type 3 route. Each is whole: bgp4rd composes it from the
  transposed label before it gets here. A VXLAN or MPLS VNI refuses a
  `sid`, and an SRv6 VNI refuses a `label`.
- **`srv6:`** opens the edge, and needs a restart to change, as `core:`
  does. Without it, a frame for a PE's SID is a drop, `no_srv6_edge`.

### What the Forwarder does

| From | What | Action |
| --- | --- | --- |
| a port | a frame to a remote MAC | `EncapsL2` to that MAC's End.DT2U SID |
| a port | a broadcast, multicast or unknown frame | the other ports, and `EncapsL2` to each flood entry's End.DT2M SID |
| the core | our End.DT2U SID, a known local MAC | that port (RFC 8986 section 4.11, S04 to S06) |
| the core | our End.DT2U SID, a MAC not known here | every port (S08) |
| the core | our End.DT2M SID | every port (section 4.12, S04) |
| the core | a remote MAC | dropped, `split_horizon` |
| the core | a SID we did not give out | dropped, `unknown_sid` |

Nothing is learned from the core. End.DT2M has no Arg.FE2 here, since
the edge is single-homed.

### The API

| Method | What |
| --- | --- |
| `vni.add` | takes `encap: srv6` and `sids`, as the file |
| `vni.sids` | `vni`, `unicast`, `bum`: sets them; `changed` says if they moved |
| `show.sids` | each SID given out: `sid`, `vni`, `kind` |
| `show.vnis` | an SRv6 VNI adds `sids` and `flood_sids` |
| `show.macs` | a remote MAC over SRv6 adds its `sid` |
| `show.transport` | each remote SID: `encap` `srv6`, `pe`, `sid`, `prefix`, `gateway`, `dev`, `error`, `since`. MPLS rows now say `encap` `mpls` |
| `show.counters` | adds `sids`: per SID, `rx` for ours and `tx` for the far PEs' |
| `show.status` | adds `srv6_source` |

`show.transport`'s SRv6 rows are `ip -j -6 route get fibmatch SID`, read
every second. The send does not wait on them, since the kernel routes
each packet; they show a person what bgp4rd's resolvability check sees.
A SID reached only by the default route is an `error`, as bgp4rd says.

A reload sets the file's SIDs in place. A file with no SIDs leaves what
`vni.sids` set. A change of `encap` replaces the VNI.

## Measured, Linux 7.0, 2026-12-04

`test/lab/srv6_test.rb`: five namespaces, two hosts, pe1 and pe2 running
vtep4rd, and P forwarding plain IPv6. It passed 5 of 5 on ospflab.

- Pings cross both ways.
- On P's link from pe1: an IPv6 packet from `fc00:0:1::1` to pe2's
  End.DT2U SID, Next Header 143, no SRH, and h1's frame as the payload.
- The ARP request reaches pe2's End.DT2M SID, the rest its End.DT2U SID.
- A ping of 1418 octets crosses, a packet of 1500 on a 1500 link; one
  of 1419 is dropped as `too_big`, and nothing is fragmented.
- Next Header 143 to pe2's own address, no SID, is dropped as
  `unknown_sid`.
- `show.transport` gives `fc00:0:2::/48` via P for both far SIDs.
