# VLANs over VXLAN

vtep4rd carries VLANs as `docs/design/vlan-vni.md` asks (approved
2026-11-28): the kernel's VLAN devices are its ports, one VNI each.
vtep4rd never reads a tag. Built: step 1, the parent rule and the
inner tag drop. routescope's labs are steps 2 and 3.

## A VLAN is a port

Make the VLAN devices before vtep4rd starts, in its namespace:

```sh
ip link add link eth2 name eth2.100 type vlan id 100 && ip link set eth2.100 up
ip link add link eth2 name eth2.200 type vlan id 200 && ip link set eth2.200 up
```

and name them as ports:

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

The kernel takes the tag off a frame coming in and puts it back on a
frame going out. A frame on a VLAN with no device is dropped by the
kernel, before vtep4rd, and counted in the parent's `rx dropped`.
QinQ is the same, with an 802.1ad device and a C-VLAN device on it:

```sh
ip link add link eth2 name eth2.1000 type vlan proto 802.1ad id 1000
ip link add link eth2.1000 name eth2.1000.10 type vlan id 10
```

vtep4rd opens `eth2.1000.10`. `test/lab/vlan_test.rb` runs this
against the kernel's VXLAN, a device per VNI.

## A parent and its VLAN devices are not both ports

The parent's socket reads every VLAN's frames, untagged, so a parent
and a device above it would bridge each frame twice. One interface is
either a plain port or the parent of VLAN ports, never both (the
owner's rule). A lab that needs both runs two links.

vtep4rd reads `/sys/class/net/NAME/lower_*` (`Vtep::Stack`) and
refuses such a set, at any depth, so `eth2` with `eth2.1000.10` too:

```
vtep4rd: port q0 is below q0.100: a parent and its VLAN devices are not both ports
```

At start it refuses the file before opening a port. `vni.add` and
`config.reload` answer the same as an error.

## A tagged frame from the tunnel is a drop

RFC 7348 section 6.1: "Decapsulated VXLAN frames with the inner VLAN
tag SHOULD be discarded unless configured otherwise." A frame from the
tunnel whose EtherType is 0x8100 or 0x88a8 is the finding
`inner_vlan`, a drop under the `rfc` and `strict` policies, counted in
`show.counters` and published as a `drop` event. Its source is not
learned. The `lenient` policy delivers it, as it delivers everything.
Over MPLS, `from_core` does not check it, and delivers it: RFC 7432
section 6 keeps the tag over MPLS (decided 2026-11-29, question 2 of
`docs/design/vlan-vni.md`).

`inner_vlan_tag` in `VXLAN::Fault` is that packet. The kernel's VXLAN
delivers it (`docs/fault-matrix.md`).

## A frame too big for its port is a drop

A port's frame is sent as it is. The kernel refuses one longer than
the device's MTU plus 14 octets, 18 with one tag, with `EMSGSIZE`
(`docs/design/vlan-notes.md`). Such a frame is the drop `too_big`, as
a frame too big for the underlay is. Any other send the kernel refuses,
`ENETDOWN` on a port taken down or `ENOBUFS`, is the drop
`send_failed`. Both are counted in `show.counters` and published as a
`drop` event with the port, or the remote VTEP for a tunnel or core
send, and the kernel's message.

## A known limit

The kernel takes out a second tag too, and a plain port's only tag. A
frame with two tags on `eth2.100`, or a tagged frame on a plain port,
reaches vtep4rd untagged, and is bridged with that tag lost
(`docs/design/vlan-notes.md`).
