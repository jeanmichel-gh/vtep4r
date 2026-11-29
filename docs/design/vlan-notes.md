# VLAN notes: noise, counting and reading tags

Status: notes, not a plan, 2026-11-28. Nothing here is to be built.

These came up while `docs/design/vlan-vni.md` was written, and were set
aside by the owner (2026-11-28): to teach, learn and play with a
protocol, a lab does not need background noise. It may become a
project of its own, much later. What was measured is kept here so that
it need not be found again. Every number is from ospflab, kernel
7.0.0-43, in network namespaces joined by a veth, unless said otherwise.

## The idea: background traffic on a trunk

A generator of tagged frames over a range of VLANs, as noise on a
trunk while a scenario runs. It would show that the VLANs a leaf serves
keep working under load on those it does not, that only the served
VLANs' MACs reach a VTEP, and that every frame sent is accounted for.

What was decided for it, should it come back:

- It is datalink-socket's, as a tool of its own, `datalink-gen`, a
  class and a command beside `arp-scan` and `arp-spoof`: `send` for a
  count of frames, `run` until stopped, `count` for a receiver.
  vtep4r-sim would be only its HTTP face (`POST /api/frame`,
  `/api/background`, `/api/count`) so a scenario can drive it.
- No C code and no gem beyond what a repository has.

### How fast Ruby writes

One Ruby 3.3.8 process with datalink-socket, round robin over a list
of prebuilt frames:

```
ruby 3.3.8 vids 1-4094 size 64: 5624769 frames in 5.00s, 1124951/s
  gB0 rx: 5624769  rx_dropped: 5623395  gB0.100 rx: 5524803
```

1,104,685 a second on one VID, 1,022,443 at 1500 bytes. The far end
counted every frame. Of the 5,624,769, 1,374 were on VID 100, the only
VID with a device (5,624,769 / 4,094); the rest were in `rx_dropped`.
So a generator needs a rate it may not pass: unbounded, it takes a core
of a shared VM and floods a VNI faster than vtep4rd forwards, which
was not measured. A cap of 10,000 a second was the draft's.

### What a frame would carry

A label in the payload, after ethertype 0x88b5 (IEEE 802's local
experimental ethertype, from memory), big endian, 38 bytes:

| Bytes | Field | |
| --- | --- | --- |
| 4 | magic | `DLG1` |
| 4 | run | random per run, so an older run's frame is never counted |
| 2 | vid | the outer VID it was sent on, 0 for untagged |
| 2 | inner vid | the C-VID under an S-tag, else 0 |
| 4 | vni | the VNI it must arrive in, from a `{vid: vni}` map; 0 when it must be dropped |
| 8 | seq | per VID, from 1 |
| 8 | sent | `CLOCK_MONOTONIC` in ns; containers with no time namespace share it |
| 2 | size | the frame's length as sent |
| 4 | crc | CRC-32 of the frame up to this field |

With two tags the header is 22 bytes, so a QinQ frame still fits in
60. A receiver, told its device's VNI, would count per VID: received,
lost (gaps in `seq`), duplicate, reordered, wrong VNI, leaked (VNI 0),
bad CRC, and latency. The payload's `vid` and the device a frame
arrives on say where it came from, so the receiver never needs a tag.

A receiver reads frames that are not for its MAC, with no promiscuous
mode, on a parent and on a VLAN device:

```
gB0 read: {[1514, :otherhost]=>2}
gB0.100 read: {[1514, :otherhost]=>1}
```

Every frame accounted for would be: on a served VID, sent = received at
each receiver + vtep4rd's drops with a reason; on an unserved VID, no
receiver counts it and the leaf parent's `rx_dropped` rises by at least
the number sent.

### Frame sizes and jumbo frames

What the kernel takes from datalink-socket's `send` on a veth:

```
--- mtu 1500
tags 0 size 1514: sent
tags 0 size 1515: Errno::EMSGSIZE: Message too long - send(2)
tags 1 size 1518: sent
tags 1 size 1519: Errno::EMSGSIZE: Message too long - send(2)
tags 2 size 1522: Errno::EMSGSIZE: Message too long - send(2)
--- mtu 9000 on both ends and the VLAN device
tags 0 size 9014: sent
tags 1 size 9018: sent
tags 1 size 9019: Errno::EMSGSIZE: Message too long - send(2)
tags 2 size 9022: Errno::EMSGSIZE: Message too long - send(2)
--- sender 9000, receiver 1500
tags 0 size 1514: sent
tags 0 size 1600: Errno::ENOBUFS: No buffer space available - send(2)
```

MTU + 14, and 4 more for one tag, but not 8 for two: a QinQ frame is at
most MTU + 18. A veth whose peer has the smaller MTU refuses with
`ENOBUFS`. containerlab's links are 9500 (in `evpn-vxlan-frr`:
`eth1=9500 eth2=9500`, `eth0=1500`). vtep4rd's `mtu` (1500 by default)
is the underlay's, and a frame over `mtu` - 36 (`OVERHEAD`) is a
`too_big` drop.

**A gap found in vtep4rd.** `execute` in `vxlan/daemon/vtepd.rb`
rescues `SystemCallError` from `@ports.send` with a warning in the log
and counts nothing. So a frame too big for its port, `EMSGSIZE`, is
lost with no drop and no counter. Not fixed; noted in the pull request.

## What datalink-socket sees of tags

**It writes a tag as given, and reads with the outer tag taken out.**
An 802.1Q frame (VID 100) and a QinQ frame (S 1000, C 10) written on
`gA0`, read on both ends, bytes 12 to 21:

```
gB0 read 60 bytes, otherhost, bytes 12..21: 88b5 7171 7171 7171 7171
gB0 read 60 bytes, otherhost, bytes 12..21: 8100 000a 88b5 7171 7171
gA0 read 64 bytes, outgoing, bytes 12..21: 8100 0064 88b5 7171 7171
gA0 read 64 bytes, outgoing, bytes 12..21: 88a8 03e8 8100 000a 88b5
```

tcpdump on `gB0` shows both tags, which libpcap puts back from the
auxdata. With `rx-vlan-offload` off the reads were the same, byte for
byte: the kernel's receive path moves the tag into the packet's
metadata, not the veth. A tagged frame written on a parent leaves with
PCP and DEI as written (`vlan 10, p 3, DEI`).

**datalink-socket's ARP tools work on a VLAN device.** `arp-scan -i
gA0.100` found `172.16.10.2` behind `gB0.100`; its requests left with
`vlan 100`, the replies read untagged. Neither tool builds or reads a
tag.

**`Frame` loses the DEI bit.** `Frame.parse` reads the PCP (`tci >>
13`) and the VID (`tci & 0x0fff`), and `encode` writes only those two;
it does not parse a 0x88a8 tag. Read from `lib/datalink/frame.rb`, not
run.

**A second tag is taken out too, and a plain port's only tag.**
Three double-tagged frames on `gA0` (802.1Q 100 then 802.1Q 50, then
802.1ad 50, then 802.1Q 60 PCP 5) read on `gB0.100` as 56 bytes with no
tag. The device counted them dropped after its socket read them:

```
gB0: rx 3 dropped 0
gB0.100: rx 3 dropped 3
```

On `gB0` with no VLAN device, a single-tagged frame reads as untagged.
This is `vlan-vni.md`'s known limit.

## Reading the tags the kernel takes out

Needed only for a VNI that keeps tags (RFC 8365's VLAN Bundle, QinQ
with C-tags kept). Four ways were tried.

**`PACKET_AUXDATA` with `recvmsg`: not from Ruby.** With the option set
(`SOL_PACKET` 263, option 8), each read has a `tpacket_auxdata` with
the TCI and the TPID (status `TP_STATUS_VLAN_VALID` 0x10,
`TP_STATUS_VLAN_TPID_VALID` 0x40):

```
len=42 inline_type=0x806 aux(lvl=263,type=8) tpid=0x8100 vid=10 pcp=0 dei=0
len=46 inline_type=0x8100 aux(lvl=263,type=8) tpid=0x88a8 vid=30 pcp=0 dei=0
```

That was read with libc's `recvmsg` through Fiddle, flags 0. Ruby's
own `Socket#recvmsg` always adds `MSG_CMSG_CLOEXEC`, which a packet
socket refuses, on 3.3.8, 3.4.13 and 4.0.10, `scm_rights` or not:

```
recvmsg(5, {msg_namelen=2048}, MSG_CMSG_CLOEXEC) = -1 EINVAL (Invalid argument)
4.0.10 recvmsg {scm_rights: false}: Errno::EINVAL: Invalid argument - recvmsg(2)
```

Fiddle is out under the no-gem rule.

**A `TPACKET_V2` receive ring: pure Ruby on 3.2 to 3.4, not on 4.0.**
The kernel writes frames into slots of a shared memory block, and each
slot's header holds the tag. `Socket#setsockopt` makes the ring and
`IO::Buffer.map` maps it:

```ruby
s = Socket.new(17, Socket::SOCK_RAW, [3].pack('n').unpack1('S'))   # AF_PACKET, ETH_P_ALL
s.setsockopt(263, 10, [1].pack('i'))                                # PACKET_VERSION, TPACKET_V2
s.setsockopt(263, 5, [1 << 16, 4, 2048, 128].pack('L4'))            # PACKET_RX_RING
s.bind([17, 3, ifindex].pack('SnI') + "\0" * 12)
ring = IO::Buffer.map(s, 1 << 18, 0)
# slot i at i * 2048: u32 status (1 = TP_STATUS_USER), u32 len, u32 snaplen,
# u16 mac, u16 net, u32 sec, u32 nsec, u16 vlan_tci, u16 vlan_tpid.
# Read the frame at off + mac, snaplen bytes; then set status to 0.
```

```
3.4.13: mapped 262144 bytes on Socket
gB0 len 60 status 0x20000051 tag tpid=0x8100 vid=100 pcp=3 dei=1 -> 64 bytes, 12..21: 8100 7064 88b5 7171 7171
gB0 len 60 status 0x20000051 tag tpid=0x88a8 vid=1000 pcp=0 dei=0 -> 64 bytes, 12..21: 88a8 03e8 8100 000a 88b5
```

The same on 3.2.11 and 3.3.8, and 368,281 frames a second read where
`recvfrom` read 149,093. Ruby 4.0.10's `IO::Buffer.map` refuses any
object with no file size, `ArgumentError: Invalid negative or zero
file size!`, on the socket, on `File.for_fd` and with a `size` method.

**A tc redirect to a dummy device: every Ruby, datalink-socket as it
is.** The kernel puts the tag back into the frame on the way out of a
device that cannot carry it aside, and a dummy cannot
(`tx-vlan-offload: off [fixed]`). The port's ingress goes there, and
the frames are read as the dummy's outgoing ones:

```sh
ip link add rx0 type dummy && ip link set rx0 up
tc qdisc add dev gB0 clsact
tc filter add dev gB0 ingress matchall action mirred egress redirect dev rx0
```

```
rx0 read 60 bytes, outgoing, bytes 12..21: 88b5 7171 7171 7171 7171
rx0 read 64 bytes, outgoing, bytes 12..21: 8100 7064 88b5 7171 7171
rx0 read 64 bytes, outgoing, bytes 12..21: 88a8 03e8 8100 000a 88b5
```

The same on 3.3.8 and 4.0.10. On an 802.1ad device the C-tag came back
(`8100 000a 88b5`). 30,000 of 30,000 read at 10,000 a second; flat out
40 to 53 thousand a second. The frames no longer reach the port's own
IP stack. The owner's choice, had it been built: vtep4rd sets it up and
removes it itself, and writes on the port, where tags leave as written.

**A socket filter that marks a frame with a tag left: pure Ruby.** A
classic BPF program loads whether the metadata holds a tag
(`SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT`, -0x1000 + 48, from
`linux/filter.h`) and cuts such a frame to 13 bytes, which no real
frame is. `[n, insns].pack('S x6 p')` gives `struct sock_fprog` its
pointer:

```ruby
def insn(code, jt, jf, k) = [code, jt, jf, k & 0xffffffff].pack('S C C L')
prog = insn(0x20, 0, 0, -0x1000 + 48) +   # ld [vlan_tag_present]
       insn(0x15, 0, 1, 0) +              # jeq #0, keep, mark
       insn(0x06, 0, 0, 0xffff) +         # keep: ret #65535
       insn(0x06, 0, 0, 13)               # mark: ret #13
s.setsockopt(Socket::SOL_SOCKET, 26, [prog.bytesize / 8, prog].pack('S x6 p'))   # SO_ATTACH_FILTER
```

```
3.3.8 gB0.100: 60 bytes, src 02aaaaaaaa01
3.3.8 gB0.100: 13 bytes, src 02aaaaaaaa01 (had a tag left)
3.3.8 gB0.100: 13 bytes, src 02aaaaaaaa01 (had a tag left)
3.3.8 gB0: 13 bytes, src 02aaaaaaaa01 (had a tag left)
```

The same split on 4.0.10. It would let vtep4rd drop the frames of
`vlan-vni.md`'s known limit, counted, instead of bridging them.
