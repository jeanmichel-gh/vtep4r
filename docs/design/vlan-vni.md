# VLANs and QinQ over VXLAN

Status: approved by the owner, 2026-11-28. Step 1 is built in this pull request.

This answers the open question in `docs/design/vtep4r.md`: "VLAN tags.
802.1Q on a port, mapping a VLAN to a VNI." The kernel's VLAN devices
do the tagging, and vtep4rd opens them as ports (the owner's
direction, 2026-11-28). vtep4rd never needs to see a tag.

Ideas met on the way and set aside, with what was measured for them,
are in `docs/design/vlan-notes.md`: background traffic on a trunk,
counting every frame, jumbo frames, and reading the tags the kernel
takes out.

## What RFC 7348 asks

Read in `specs/rfc7348.txt`.

- Section 6, for a gateway between VXLAN and VLANs: "incoming frames
  for the non-VXLAN interfaces are mapped to a specific VXLAN overlay
  network based on the VLAN ID in the frame. Unless configured
  explicitly to be passed on in the encapsulated VXLAN frame, this VLAN
  ID is removed before the frame is encapsulated for VXLAN."
- Section 6.1, for every VTEP: "Decapsulated VXLAN frames with the inner
  VLAN tag SHOULD be discarded unless configured otherwise. On the
  encapsulation side, a VTEP SHOULD NOT include an inner VLAN tag on
  tunnel packets unless configured otherwise. When a VLAN-tagged packet
  is a candidate for VXLAN tunneling, the encapsulating VTEP SHOULD
  strip the VLAN tag unless configured otherwise."

RFC 8365 section 5.1 names the two modes in EVPN's terms. A stripped
tag, one VID to one VNI, "maps to VLAN-Based Service in [RFC7432]". An
inner tag kept "can map to VLAN Bundle Service". Section 5.1.3 says
that for the VLAN-Based Service the Ethernet Tag of the EVPN routes
"MUST be set to zero". bgp4rd already sends 0, so EVPN needs nothing.
This design is the first mode only.

RFC 7348 does not say what to do with a frame whose VID maps to no
VNI. There is no overlay for it, so it is dropped. That is ordinary
802.1Q behaviour, from memory: 802.1Q is not in `specs/`.

## What exists

Measured on ospflab, 2026-11-28, kernel 7.0.0-43, Ruby 3.3.8, in two
network namespaces joined by a veth. "Read" is datalink-socket's Linux
backend, which vtep4rd's ports use.

**A socket on a parent sees every VLAN, untagged.** Frames from VLAN
10, from VLAN 20 and untagged ones read alike on the parent, with
EtherType 0x0806 at offset 12 and no tag:

```
len=42 type=0x806 head=ffffffffffff7a22fbd41dff0806000108000604
len=42 type=0x806 head=ffffffffffff7a22fbd41dff0806000108000604
len=42 type=0x806 head=ffffffffffff7a22fbd41dff0806000108000604
```

The kernel takes the outer tag out on the way in, whatever the veth's
`rx-vlan-offload`. So a vtep4rd port on a trunk would bridge every VLAN
into one VNI, tags lost.

**A socket on a VLAN device sees its VLAN only, untagged.** With
sockets on `a0.10` and on `a0` at once, and ARP sent on VLAN 10, VLAN
20 and untagged, `a0.10` read only VLAN 10's frames, and `a0` read all
three:

```
a0.10: len=42 type=0x806 arp_target=192.0.2.9
a0: len=42 type=0x806 arp_target=192.0.2.9
a0: len=42 type=0x806 arp_target=198.51.100.9
a0: len=42 type=0x806 arp_target=203.0.113.9
```

**A frame written on a VLAN device leaves tagged.** An untagged frame
written on `a0.10` reached the far end as
`ethertype 802.1Q (0x8100) ... vlan 10, p 0`.

**A frame on a VLAN with no device is dropped by the kernel.** Five
frames on VID 999 and two on VID 100 were sent to a port with only a
VLAN 100 device. The socket on `a0.100` read the two. The parent's
counters, before and after:

```
before: a0 packets=0 dropped=0; a0.100 packets=0 dropped=0
after:  a0 packets=7 dropped=5; a0.100 packets=2 dropped=0
```

So vtep4rd never sees them. The parent's `rx dropped` counts them.

**An 802.1ad device takes the C-tag out too.** Behind `a0.s1000`
(802.1ad, S-VID 1000), the host sent ARP on S 1000 / C 10 and on S
2000 / C 10. The socket read only S 1000's, with no tag at all. So the
C-VLANs of one S-VLAN read alike there, and a device per C-VLAN on top
(`a0.s1000.10`) separates them, as on the host side.

**A C-tagged frame written on an 802.1ad device leaves double
tagged:** `ethertype 802.1Q-QinQ (0x88a8) ... vlan 1000, p 0, ethertype
802.1Q (0x8100), vlan 10`. The host's `b0.s1000.10` read it with both
tags gone.

**A VLAN device names its parent in sysfs.** `/sys/class/net/d0.100/`
has `lower_d0`, and `/sys/class/net/d0/` has `upper_d0.100`.

**Containers can make VLAN devices.** In two containers on a Docker
network, with `NET_ADMIN`, `eth0.100` pinged across, 2 of 2. Without
`NET_ADMIN`, `ip link add` answers `Operation not permitted`.
containerlab's nodes run privileged.

## The design

### A VLAN is a port

The kernel maps VLANs. vtep4rd's file names VLAN devices as ports, as
it names `eth2` today:

```yaml
local: 10.255.0.11
vnis:
  - vni: 100
    ports: [eth2.100]
    flood: [10.255.0.12]
  - vni: 200
    ports: [eth2.200]
    flood: [10.255.0.13]
```

The kernel strips the tag on the way in and puts it back on the way
out, as RFC 7348 section 6.1 asks. A frame on a VLAN with no device is
dropped by the kernel. The device's name carries the VLAN into
`show.vnis`, `show.macs` and routescope, so the API is unchanged.

The device is made in the leaf's namespace before vtep4rd starts. In a
lab, vtep4rd's container does it in its `cmd`, since it shares the
leaf's namespace:

```sh
until ip link show eth2 >/dev/null 2>&1; do sleep 0.2; done
ip link add link eth2 name eth2.100 type vlan id 100; ip link set eth2.100 up
exec vtep4rd -f /etc/vtep4r/vtep4rd.yml
```

QinQ is the same, with an 802.1ad device and a device per C-VLAN on
it: `eth2.1000` (`type vlan proto 802.1ad id 1000`), then `eth2.1000.10`
(`type vlan id 10`). vtep4rd opens `eth2.1000.10`.

### What vtep4rd adds

Two things.

1. **A parent and its VLAN devices are not both ports.** The owner's
   rule (2026-11-28): a VLAN is `eth2.VID`, untagged traffic is plain
   `eth2`, and one interface is never both. A lab that needs both runs
   two links between the same two nodes. The parent's socket reads
   every VLAN's frames, untagged (measured above), so with both each
   frame would be bridged twice. At start, and on `vni.add` and
   `config.reload`, vtep4rd reads `/sys/class/net/NAME/lower_*` for
   every port, and refuses a set where one port is below another. The
   answer names both. This covers QinQ too: `eth2.1000` is below
   `eth2.1000.10`.
2. **A tagged inner frame from the tunnel is dropped**, `inner_vlan`:
   a frame with 0x8100 or 0x88a8 at offset 12 (RFC 7348 section 6.1,
   "SHOULD be discarded unless configured otherwise"). From the tunnel
   the frame is bytes in a UDP payload, so the tag is in it, and this
   is a check of two bytes. Today vtep4rd delivers it. It is counted in
   `show.counters` and is a `drop` event. This is for VXLAN bridge
   domains. Whether `from_core` does the same over MPLS is open, since
   RFC 7432's text on it is not read yet.

`too_big` is unchanged. A VLAN device's frames are already untagged.

### A known limit

The kernel takes out one tag more than this design uses. A frame with
a second tag under VLAN 100 reaches `eth2.100`'s socket with no tag
left, and a tagged frame on a plain port reads as untagged (measured,
`docs/design/vlan-notes.md`). vtep4rd bridges such a frame into the
port's VNI with that tag lost. Nothing here sends one, and the hosts
of these labs send only what their devices make. A way to drop them,
a socket filter in pure Ruby, is in the notes.

### The fault catalog

`inner_vlan_tag` joins `VXLAN::Fault`: a valid packet whose inner frame
has an 802.1Q tag. It expects `drop` (RFC 7348 section 6.1). The
matrix records the kernel's answer. It is not assumed.

## The labs

Ruby first: every lab runs isis4rd under the fabric and vtep4rd on
every leaf, as `vxlan-ruby` does. The kernel's own VXLAN is the interop
check, in vtep4r's lab tier. Each lab is a folder under routescope's
`routescope/labs/`, beside `vxlan-ruby`, with flood and learn (static
flood lists), so nothing but VLANs is new. Every frame comes from the
hosts' own VLAN devices; no lab injects frames on a host.

Interface names are at most 15 characters in Linux. `eth2.1000.10` is
12.

### Lab 1, `vxlan-vlan-ruby`: three VLANs on one trunk

```
                         s1  isisd, 10.255.0.1
                     /    |    \
          10.0.1.0/30  10.0.2.0/30  10.0.3.0/30      IS-IS level 1, area 49.0001
                   /      |      \
                 l1       l2       l3                isisd, 10.255.0.11, .12, .13
          l1-vtep, inj  l2-vtep  l3-vtep             vtep4rd in each leaf's namespace
      eth2.100 .200 .300  eth2   eth2.200 .300
                 |        |        |
                h1       h2       h3
   eth1.100 .200 .300   eth1    eth1.200 .300
```

| VNI | l1 | far end | Addresses |
| --- | --- | --- | --- |
| 100 | `eth2.100` | l2 `eth2`, untagged | 172.16.10.1 (h1), .2 (h2) |
| 200 | `eth2.200` | l3 `eth2.200` | 172.16.20.1 (h1), .3 (h3) |
| 300 | `eth2.300` | l3 `eth2.300` | 172.16.30.1 (h1), .3 (h3) |

- VLAN 100 goes to l2 and VLANs 200 and 300 to l3, as the owner asked.
- h2 is untagged. So VNI 100 is VLAN 100 at one end and no VLAN at the
  other: a VID matters only on its own port.
- l1's flood lists: VNI 100 to `10.255.0.12`, VNIs 200 and 300 to
  `10.255.0.13`. l2's and l3's: `10.255.0.11`.
- h1 sets `eth1`'s MAC to `02:00:00:00:01:01`. Its three VLAN devices
  take that MAC, as a VLAN device takes its parent's (every frame from
  `b0`'s devices had `b0`'s source MAC). So one MAC is in three VNIs at
  l1, each in its own table.
- `inj` runs vtep4r-sim in l1's namespace, as in `vxlan-ruby`.

Its scenarios:

- `baseline`: IS-IS up; h1 pings h2 on VLAN 100, and h3 on 200 and 300.
  At l1, h1's MAC is local in VNIs 100, 200 and 300, on `eth2.100`,
  `eth2.200` and `eth2.300`. h2 is behind `10.255.0.12` in VNI 100,
  h3 behind `10.255.0.13` in 200 and 300. l2 has no VNI 200 or 300,
  and l3 no VNI 100.
- `vlan-down`: h3's `eth1.300` goes down, then up. VLAN 300's ping
  stops and comes back, and VLAN 200's never stops. routescope's
  `interface:` step already takes a device that is not a link: measured
  on 2026-11-29, routescope `docs/design/device-down.md`.
- `unknown-vlan`: h1 has a fourth device, `eth1.400`, with
  172.16.40.1/24 and a MAC of its own, `02:00:00:00:04:01`. l1 has no
  VLAN 400. h1's ping to 172.16.40.2 fails, no VTEP learns
  `02:00:00:00:04:01`, and VLANs 100, 200 and 300 still ping.
- `inner-tag`: `inj` sends `inner_vlan_tag` in VNI 200 to l3. l3-vtep
  drops it (`vxlan_drops` with `reason: inner_vlan`) and h3 does not
  learn its source.

### Lab 2, `vxlan-qinq-ruby`: an S-VLAN and C-VLAN pair is one VNI

QinQ terminated at the leaf. Two customers share h1's trunk, each on
an S-VLAN of its own, and both use C-VLAN 10.

```
                         s1
                     /    |    \
                 l1       l2       l3
      eth2.1000.10        eth2.10   eth2
      eth2.1000.20        eth2.20
      eth2.2000.10
                 |        |        |
                h1       h2       h3
   eth1.1000.10 .1000.20 .2000.10   eth1.10 .20   eth1
```

| VNI | Customer | l1 (S, C) | far end | Addresses |
| --- | --- | --- | --- | --- |
| 1010 | A | `eth2.1000.10` (1000, 10) | l2 `eth2.10`, C-tag only | 172.16.10.1, .2 |
| 1020 | A | `eth2.1000.20` (1000, 20) | l2 `eth2.20`, C-tag only | 172.16.20.1, .2 |
| 2010 | B | `eth2.2000.10` (2000, 10) | l3 `eth2`, untagged | 172.16.110.1, .3 |

- At l2, customer A's site has C-VLANs and no S-tag: the S-tag is
  popped across the tunnel. At l3, customer B's site is untagged.
- C-VLAN 10 is in both customers, in VNIs 1010 and 2010. The
  `isolation` scenario shows each VNI learns only its own customer's
  MACs.
- h1 cannot hold one subnet on two devices, so the customers' subnets
  differ. Isolation is shown by the MAC tables, not by a clash of
  addresses.
- `unknown-vlan` here: h1 has `eth1.1000.30`, a C-VLAN l1 has no
  device for. Its ping fails, and VLAN 10 of both customers still
  pings.

Neither lab needs code beyond steps 1 and 2 below.

## Tests

- **Unit**, no root: the Forwarder's `inner_vlan` drop; the port check
  on a fake `/sys`, refusing a parent with its child and a QinQ device
  with its C-VLAN device; `inner_vlan_tag` in the catalog.
- **Functional**, no root: two vtep4rd on loopback wires. A tagged
  inner frame dropped.
- **Lab**, root: `test/lab/kernel_test.rb` gains a run with VLAN
  devices on one trunk in network namespaces, against the kernel's
  VXLAN. A trunk to vtep4rd in one VNI per VLAN, pings per VLAN. The
  kernel side is either a VXLAN device per VNI in its own bridge, or
  one vlan-aware bridge with a single VXLAN device mapping VIDs to
  VNIs, which FRR uses. Which runs on kernel 7.0 is measured first.
- **The fault matrix** gains `inner_vlan_tag`, regenerated.

## Work

1. vtep4r: the port check, the `inner_vlan` drop, `inner_vlan_tag` in
   the catalog and the matrix, and the lab tier run with VLAN devices.
2. routescope: lab 1 and lab 2, with their scenarios but `vlan-down`.
3. routescope: `vlan-down`, and the `interface:` step on a device that
   is not a link made a decided feature, in routescope
   `docs/design/device-down.md` (approved 2026-11-29).

## As built

Step 1, 2026-11-28 (#19):

- `inner_vlan` is a finding of `Validation`, where every receive-side
  rule lives, not a check in the Forwarder. So `from_tunnel` drops the
  frame before it learns from it, the existing counters and `drop`
  events cover it, and the `lenient` policy delivers it as it delivers
  everything.
- `inner_vlan_tag` is not marked `vtep`: with no `inner_vlan: keep`,
  what is right does not depend on a VTEP's configuration.
- The kernel's VXLAN delivers it (`docs/fault-matrix.md`). Section 6.1
  is a SHOULD, so the kernel may.
- The parent rule is `Vtep::Stack`, which reads `lower_*` entries to
  any depth. vtep4rd refuses a file before opening a port; `Switch`
  refuses `vni.add` and `config.reload`.
- vtep4rd on VLAN devices, against a kernel VXLAN device per VNI, is
  `test/lab/vlan_test.rb`: both VLANs ping across, the host's one MAC
  is in both VNIs on its own ports, a VLAN with no device is never
  bridged, and the file with `q0` and `q0.100` is refused against the
  kernel's own `/sys`. 3 runs of 3 passed. The kernel side is a VXLAN
  device per VNI; the vlan-aware bridge was not needed.
- `two_vteps_test.rb` sends a tagged frame through two vtep4rd: the
  far one drops it as `inner_vlan` and learns nothing from it.

## Later

- **VLAN-Aware Bundle.** Several VNIs in one MAC-VRF, each identified
  by its Ethernet Tag (RFC 8365 section 5.1.2, option 2). That is
  bgp4rd's work: section 5.1.3 says that for locally assigned VNIs the
  Ethernet Tag "MUST be set to a VID". vtep4rd needs nothing more.
- **VLAN Bundle, QinQ with the C-tags kept**, `inner_vlan: keep`. It
  needs the tags the kernel takes out. How to read them with no C and
  no gem is measured in `docs/design/vlan-notes.md`.
- **EVPN versions of these labs**, on bgp4rd, once the flood and learn
  ones pass.
- **VID translation over MPLS.** Pop one inner tag in `from_core`,
  as RFC 7432 section 6.1 asks of a disposition PE when a VLAN has a VID
  per PE. Question 2 below.
- **PCP.** The kernel's VLAN devices map priorities with their own
  `egress-qos-map`. RFC 7348 is not read on mapping PCP to the outer
  header, so nothing is claimed.

## Questions

1. **A parent with its VLAN devices.** Decided by the owner
   (2026-11-28): never both on one interface; two links when a lab
   needs both.
2. **`inner_vlan` over MPLS.** Decided: no drop. Should `from_core`
   drop a tagged inner frame too? RFC 7432 was read on it on 2026-11-29, from routescope's
   `specs/rfc/rfc7432.txt`. "tagged" is only in section 6, and its one
   erratum (5554) is on section 7's label encoding. What section 6 says
   of the tag over MPLS, by service interface:

   | Service interface | The tag over MPLS |
   | --- | --- |
   | 6.1 VLAN-Based, one VID on every PE | Nothing. |
   | 6.1 VLAN-Based, a VID per PE | "the Ethernet frames transported over an MPLS/IP network SHOULD remain tagged with the originating VID, and a VID translation MUST be supported in the data path and MUST be performed on the disposition PE." |
   | 6.2 VLAN Bundle | "The MPLS-encapsulated frames MUST remain tagged with the originating VID. Tag translation is NOT permitted." |
   | 6.3 VLAN-Aware Bundle, one VID | "an MPLS-encapsulated packet MUST carry that VID." |
   | 6.3 VLAN-Aware Bundle, a VID per PE | "the Ethernet frames transported over the MPLS/IP network MUST remain tagged with the originating VID, and VID translation is performed on the disposition PE." |

   So RFC 7432 has no rule like RFC 7348 section 6.1's. Over MPLS a
   tag is a SHOULD or a MUST in four of the five cases, and the fifth
   says nothing. vtep4rd is VLAN-Based. With one VID on every PE, a
   tagged frame from the core is not expected, nor forbidden. With a
   VID per PE, a peer PE should send it tagged with its own VID, and
   vtep4rd, the disposition PE, must translate it.

   Today `from_core` delivers it as it came. It leaves by the port's
   VLAN device with the far PE's tag still inside, so the CE gets two
   tags: the known limit above.

   Recommendation: no drop in `from_core`. It would cite no RFC, and it
   would break the VLAN-Based case with a VID per PE. Later, as section
   6.1 asks of a disposition PE: pop one inner tag before delivery. A
   VLAN-Based MAC-VRF has one VLAN, so that tag is the originating VID,
   and the port's VLAN device adds the local one. It needs a fault case
   and an interop check against a PE that sends tagged frames. No
   released router has been checked for sending them.

   Decided by the owner (2026-11-29): no drop in `from_core`. The pop
   is under Later.
