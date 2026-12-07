# vtep4r capture

What a VTEP puts on the core, captured beside a router and dissected,
one JSON line per packet, for routescope's packet pane. The design is
routescope's `docs/design/vtep-capture.md` (approved 2026-12-07), step 7
of `docs/design/vtep4r.md`.

## Running it

```sh
vtep4r capture -i eth1                  # live, as root or with CAP_NET_RAW for tcpdump
vtep4r capture -i any                   # every interface, as Linux cooked capture v1
vtep4r capture -r core.pcap             # a file, - for stdin
vtep4r capture -i eth1 -f 'udp' -c 10   # another filter, ten packets
```

routescope runs the image `vtep4r-capture:latest` as `IMAGE capture -i
IFACE`, in the router's network namespace. The image is the
`Dockerfile`'s `capture` target, with `exe/vtep4r` as its entrypoint:

```sh
docker build --target capture -t vtep4r-capture:latest --build-context datalink-socket=../datalink-socket .
```

## What it reads

One form per bridge domain's encapsulation:

| Form | On the wire | Read by |
| --- | --- | --- |
| VXLAN | IPv4 or IPv6, UDP to port 4789, the header, the frame | `VXLAN::Packet#to_capture` |
| MPLS | EtherType 0x8847, the labels, a control word, the frame | `VXLAN::Mpls::Packet#to_capture` |
| SRv6 | IPv6, Next Header 143, the frame, a Routing header or none | the helper, `vxlan/capture.rb` |

Below them, the helper reads Ethernet with its VLAN tags (through
datalink-socket's `Datalink::Capture.ethernet`), Linux cooked capture
v1, IPv4, IPv6, an IPv6 Routing header (RFC 8200 section 4.4) and UDP.
The frame inside is read by datalink-socket too: its Ethernet header,
its tags, and ARP or RARP. An IP payload inside is octets.

The receive rules are the codec's. `VXLAN::Validation`'s and
`VXLAN::Mpls::Validation`'s findings are each packet's `errors`, with
their RFC sections. A reserved bit set is one, though RFC 7348 has the
receiver ignore it: the pane shows what the kernel drops and vtep4rd
passes (`docs/fault-matrix.md`).

tcpdump runs with `--immediate-mode` and `-U`, so each packet is
printed as it comes. Without `--immediate-mode`, libpcap held a packet
on `any` up to its buffer timeout: measured with one packet, 1.09 s on
`any` and 0.07 s on `lo`.

## The filter

By default `udp port 4789 or ip6 proto 143 or ether proto 0x8847`.
Measured with tcpdump 4.99.6 and libpcap 1.10.6:

- tcpdump refuses `mpls` on Linux cooked capture v1, what `-i any`
  gives: "no MPLS support for Linux cooked v1". So MPLS is `ether proto
  0x8847`.
- libpcap moves the offsets of every test after `mpls` into the MPLS
  payload, so `udp port 4789 or mpls or ip6 proto 143` kept no SRv6
  packet.
- A VLAN tag on the core link would need `vlan`, which tcpdump refuses
  on v1 too. Our labs' core links are untagged.

`test/unit/capture_test.rb` runs the filter through tcpdump on both link
types, since reading a pcap with `-r` skips it.

## What it prints

The capture line, then one line per packet. A packet of the kernel's
fixture, `test/fixtures/kernel-vxlan.pcap`; its `hex` is cut, and the
fields other than `VXLAN` are shown without their children:

```json
{
  "capture": {
    "interface": null,
    "file": "test/fixtures/kernel-vxlan.pcap",
    "link": "ethernet",
    "filter": "udp port 4789 or ip6 proto 143 or ether proto 0x8847",
    "unit": "frame"
  }
}
```

```json
{
  "packet": {
    "seq": 2,
    "time": "2026-11-17T20:39:17.801685Z",
    "length": 92,
    "hex": "e6f5f53491a7265cf682f0b4...",
    "summary": "VXLAN, flags [I] (0x08), vni 100: 02:00:00:00:01:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: ARP, Request who-has 172.16.100.2 tell 172.16.100.1",
    "fields": [
      {
        "name": "Ethernet",
        "offset": 0,
        "length": 14,
        "show": "26:5c:f6:82:f0:b4 > e6:f5:f5:34:91:a7"
      },
      {
        "name": "IPv4",
        "offset": 14,
        "length": 20,
        "show": "10.9.0.1 > 10.9.0.2"
      },
      {
        "name": "UDP",
        "offset": 34,
        "length": 8,
        "show": "39636 > 4789"
      },
      {
        "name": "VXLAN",
        "offset": 42,
        "length": 8,
        "show": "flags [I] (0x08), vni 100",
        "children": [
          {
            "name": "flags",
            "offset": 42,
            "length": 1,
            "value": 8,
            "show": "0x08 [I]",
            "children": [
              {
                "name": "I",
                "offset": 42,
                "length": 1,
                "value": 1,
                "show": "set",
                "mask": 8
              },
              {
                "name": "R",
                "offset": 42,
                "length": 1,
                "value": 0,
                "show": "0x00",
                "mask": 247
              }
            ]
          },
          {
            "name": "reserved",
            "offset": 43,
            "length": 3,
            "value": 0,
            "show": "0x000000"
          },
          {
            "name": "VNI",
            "offset": 46,
            "length": 3,
            "value": 100,
            "show": "100"
          },
          {
            "name": "reserved",
            "offset": 49,
            "length": 1,
            "value": 0,
            "show": "0x00"
          }
        ]
      },
      {
        "name": "Inner frame",
        "offset": 50,
        "length": 42,
        "show": "02:00:00:00:01:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: ARP, Request who-has 172.16.100.2 tell 172.16.100.1"
      }
    ],
    "errors": []
  }
}
```

A label stack entry and a control word are bit fields: each child has a
`mask` over its parent's four octets, as the flags' I and R bits above.

## MPLS with IP inside

Nothing on the wire says a packet is EVPN's. After the bottom label, a
first nibble of 4 or 6 is an IP packet: "PW packets carried over an
MPLS PSN MUST NOT start with the value 4 (IPv4) or the value 6 (IPv6)"
(RFC 4385 section 2). Such a packet, an SR or L3VPN packet on the same
link, is shown as its labels and octets, with the summary `IP inside`
and no error.

So the MPLS catalog's `control_word_nibble`, a control word whose first
four bits are 4, reads as IP inside: the capture cannot know the labels
a VTEP gave out.
