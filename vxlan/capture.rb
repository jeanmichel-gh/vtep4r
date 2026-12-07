#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of VTEP4R.
#
# VTEP4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# VTEP4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with VTEP4R.  If not, see <http://www.gnu.org/licenses/>.
#++

require 'ipaddr'
require 'json'
require 'optparse'
require 'time'
require 'datalink/capture'
require 'datalink/capture/ethernet'
require 'vxlan/capture/field'
require 'vxlan/packet'
require 'vxlan/mpls/packet'

module VXLAN
  # vtep4r capture: what a VTEP puts on the core, captured beside a
  # router and dissected, one JSON line each, as datalink-capture prints
  # ARP's (routescope docs/design/vtep-capture.md):
  #
  #   {"capture": {"interface":, "file":, "link":, "filter":, "unit": "frame"}}   first
  #   {"packet": {"seq":, "time":, "length":, "hex":, "summary":, "fields":, "errors":}}
  #   {"error": "..."}                                            and the exit status is 1
  #
  # Three forms, one per bridge domain's encapsulation:
  #
  #   VXLAN  IPv4 or IPv6, UDP to port 4789, the header, the frame (RFC 7348 section 5)
  #   MPLS   EtherType 0x8847, the labels, a control word, the frame (docs/mpls.md)
  #   SRv6   IPv6, Next Header 143, the frame (docs/srv6.md; RFC 8986 section 10.1)
  #
  # routescope runs it in a container of its own that shares the router's
  # network namespace: docker run --network container:NODE, as IMAGE
  # capture -i IFACE, the image's entrypoint being exe/vtep4r.
  #
  # Not loaded by vtep4r.rb: vtep4rd has no use for it.
  module Capture
    # The three forms, measured with tcpdump 4.99.6 and libpcap 1.10.6.
    # MPLS is "ether proto 0x8847", not "mpls": tcpdump refuses "mpls" on
    # Linux cooked capture v1, what "any" gives, and libpcap moves the
    # offsets of every test after "mpls" into its payload. A VLAN tag on
    # the core link would need "vlan", which tcpdump refuses on v1 too.
    FILTER = 'udp port 4789 or ip6 proto 143 or ether proto 0x8847'

    # pcap link types: Ethernet, and Linux cooked capture v1 (tcpdump -i any).
    LINKS = { 1 => 'ethernet', 113 => 'sll' }.freeze

    module_function

    # A first word "capture" is dropped: routescope runs every capture
    # image as IMAGE capture -i IFACE, and exe/vtep4r passes it on.
    def run(argv, out: $stdout)
      argv = argv.drop(1) if argv.first == 'capture'
      opts = { interface: 'eth0', filter: FILTER, count: nil, file: nil }
      OptionParser.new do |o|
        o.banner = 'usage: vtep4r capture [-i IFACE] [-r FILE] [-f FILTER] [-c N]'
        o.on('-i', '--interface IFACE', 'where tcpdump captures, eth0 by default') { opts[:interface] = _1 }
        o.on('-r', '--read FILE', 'a pcap file, - for stdin, in place of tcpdump') { opts[:file] = _1 }
        o.on('-f', '--filter EXPR', "tcpdump's filter; by default VXLAN, MPLS and SRv6's Ethernet") { opts[:filter] = _1 }
        o.on('-c', '--count N', Integer, 'stop after N packets') { opts[:count] = _1 }
      end.parse!(argv)
      out.sync = true if out.respond_to?(:sync=)
      io, pid = source(opts)
      # The capture line comes once tcpdump's pcap header is read, so once
      # tcpdump has the interface open (routescope
      # docs/design/capture-several.md, contract 2).
      reader = Datalink::Capture::Pcap.new(io)
      link = LINKS.fetch(reader.link) { raise ArgumentError, "link type #{reader.link} is not supported" }
      out.puts JSON.generate(capture: { interface: opts[:file] ? nil : opts[:interface], file: opts[:file],
                                        link: link, filter: opts[:filter], unit: 'frame' })
      seq = 0
      reader.each do |rec|
        seq += 1
        out.puts JSON.generate(packet: { seq: seq, time: rec.time.utc.iso8601(6), length: rec.length,
                                         hex: rec.data.unpack1('H*') }.merge(Dissect.new(rec.data, link: link).to_h))
        break if opts[:count] && seq >= opts[:count]
      end
      0
    rescue Datalink::Capture::Pcap::Error, ArgumentError, OptionParser::ParseError, SystemCallError => e
      out.puts JSON.generate(error: e.message)
      1
    ensure
      if pid
        begin
          Process.kill('TERM', pid)
          Process.wait(pid)
        rescue SystemCallError
          nil
        end
      end
    end

    # The pcap stream: a file, stdin, or tcpdump on the interface.
    def source(opts)
      return [$stdin.binmode, nil] if opts[:file] == '-'
      return [File.open(opts[:file], 'rb'), nil] if opts[:file]

      r, w = IO.pipe
      pid = Process.spawn(*tcpdump(opts), out: w, err: File::NULL)
      w.close
      [r, pid]
    rescue Errno::ENOENT
      raise ArgumentError, 'tcpdump is not installed here'
    end

    # tcpdump's command. On "any" it takes Linux cooked capture v1: tcpdump
    # 4.99 with libpcap 1.10 writes v2 there (link type 276) unless told,
    # as datalink-capture measured. --immediate-mode hands each packet on
    # as it comes: without it, libpcap held a packet on "any" up to its
    # buffer timeout, measured at 1.09 s (0.07 s on lo), and the pane
    # showed it that late. -U writes each one out at once.
    def tcpdump(opts)
      link = opts[:interface] == 'any' ? ['-y', 'LINUX_SLL'] : []
      ['tcpdump', '--immediate-mode', '-U', '-n', '-s', '0', *link, '-w', '-', '-i', opts[:interface],
       *opts[:filter].split]
    end

    # One frame dissected, down to the VTEP's packet: the link layer with
    # its offsets, IPv4 or IPv6 and UDP, or MPLS, then the packet's own
    # to_capture. What does not parse becomes a "data" field and the
    # reason goes to errors; a frame never raises.
    #
    #   Capture::Dissect.new(octets, link: 'ethernet').to_h
    #   # => { summary:, length:, fields: [...], errors: [...] }
    class Dissect
      IPV4 = 0x0800
      IPV6 = 0x86dd
      MPLS = 0x8847
      UDP = 17
      ROUTING = 43
      ETHERNET = 143
      VXLAN_PORT = 4789
      TAGS = [0x8100, 0x88a8].freeze

      def initialize(octets, link: 'ethernet')
        @b = octets.b
        @fields = []
        @errors = []
        @summary = nil
        type, off = link == 'sll' ? sll : ethernet
        network(type, off) if off
      end

      def to_h
        { summary: @summary || 'not a VTEP packet', length: @b.bytesize, fields: @fields, errors: @errors }
      end

      private

      def f(...) = Capture.field(...)
      def u8(off) = @b.getbyte(off)
      def u16(off) = @b.byteslice(off, 2).unpack1('n')
      def u32(off) = @b.byteslice(off, 4).unpack1('N')
      def hex(off, len) = Capture.hex(@b.byteslice(off, len))

      def rest(off, name, to = @b.bytesize)
        @fields << f(name, off, to - off, hex(off, to - off)) if off < to
      end

      def short(off, len, what)
        return false if @b.bytesize >= off + len

        @errors << "#{what}: needs #{len} octets, the frame has #{@b.bytesize - off} after octet #{off}"
        rest(off, 'data')
        true
      end

      # Ethernet with its VLAN tags, as datalink-socket reads it.
      # Returns [ethertype, where its payload starts].
      def ethernet
        r = Datalink::Capture.ethernet(@b)
        unless r[:ether_type]
          @fields.concat(r[:fields])
          @errors.concat(r[:errors])
          return [nil, nil]
        end
        @fields << r[:fields].first
        [r[:ether_type], r[:payload_offset]]
      end

      # Linux cooked capture v1, with any VLAN tag libpcap puts back
      # after its protocol field.
      def sll
        return [nil, nil] if short(0, 16, 'Linux cooked header')

        kids = [f('packet type', 0, 2, u16(0)), f('link type', 2, 2, u16(2)), f('address length', 4, 2, u16(4)),
                f('address', 6, 8, hex(6, 8)), f('protocol', 14, 2, u16(14), format('0x%04x', u16(14)))]
        @fields << f('Linux cooked capture', 0, 16, nil, nil, children: kids)
        type = u16(14)
        off = 16
        while TAGS.include?(type) && off + 4 <= @b.bytesize
          type = u16(off + 2)
          @fields << f('VLAN', off, 4, nil, "VLAN #{u16(off) & 0x0fff}",
                       children: [f('tag control', off, 2, u16(off), "VLAN #{u16(off) & 0x0fff}, priority #{u16(off) >> 13}"),
                                  f('ethertype', off + 2, 2, type, format('0x%04x', type))])
          off += 4
        end
        [type, off]
      end

      def network(type, off)
        case type
        when IPV4 then ipv4(off)
        when IPV6 then ipv6(off)
        when MPLS then take(VXLAN::Mpls::Packet.new(@b.byteslice(off..)).to_capture(off))
        else
          @errors << format('ethertype 0x%04x is not IPv4, IPv6 or MPLS', type)
          rest(off, 'data')
        end
      end

      def ipv4(off)
        return if short(off, 20, 'IPv4 header')

        hlen = (u8(off) & 0x0f) * 4
        return if short(off, hlen, 'IPv4 header and its options')

        total = u16(off + 2)
        to = [off + total, @b.bytesize].min
        kids = [f('version', off, 1, u8(off) >> 4, (u8(off) >> 4).to_s, mask: 0xf0),
                f('header length', off, 1, u8(off) & 0x0f, "#{hlen} octets", mask: 0x0f),
                f('type of service', off + 1, 1, u8(off + 1), format('0x%02x', u8(off + 1))),
                f('total length', off + 2, 2, total, total.to_s),
                f('identification', off + 4, 2, u16(off + 4), format('0x%04x', u16(off + 4))),
                f('flags and fragment offset', off + 6, 2, u16(off + 6), format('0x%04x', u16(off + 6))),
                f('TTL', off + 8, 1, u8(off + 8), u8(off + 8).to_s),
                f('protocol', off + 9, 1, u8(off + 9), u8(off + 9).to_s),
                f('header checksum', off + 10, 2, u16(off + 10), format('0x%04x', u16(off + 10))),
                f('source', off + 12, 4, hex(off + 12, 4), ip(off + 12, 4)),
                f('destination', off + 16, 4, hex(off + 16, 4), ip(off + 16, 4))]
        kids << f('options', off + 20, hlen - 20, hex(off + 20, hlen - 20)) if hlen > 20
        @fields << f('IPv4', off, hlen, nil, "#{ip(off + 12, 4)} > #{ip(off + 16, 4)}", children: kids)
        transport(u8(off + 9), off + hlen, to)
        rest(to, 'padding')
      end

      def ipv6(off)
        return if short(off, 40, 'IPv6 header')

        len = u16(off + 4)
        to = [off + 40 + len, @b.bytesize].min
        kids = [f('version', off, 4, u32(off) >> 28, (u32(off) >> 28).to_s, mask: 0xf000_0000),
                f('traffic class', off, 4, (u32(off) >> 20) & 0xff, format('0x%02x', (u32(off) >> 20) & 0xff), mask: 0x0ff0_0000),
                f('flow label', off, 4, u32(off) & 0xfffff, format('0x%05x', u32(off) & 0xfffff), mask: 0x000f_ffff),
                f('payload length', off + 4, 2, len, len.to_s),
                f('next header', off + 6, 1, u8(off + 6), u8(off + 6).to_s),
                f('hop limit', off + 7, 1, u8(off + 7), u8(off + 7).to_s),
                f('source', off + 8, 16, hex(off + 8, 16), ip(off + 8, 16)),
                f('destination', off + 24, 16, hex(off + 24, 16), ip(off + 24, 16))]
        @fields << f('IPv6', off, 40, nil, "#{ip(off + 8, 16)} > #{ip(off + 24, 16)}", children: kids)
        @v6 = [ip(off + 8, 16), ip(off + 24, 16)]
        transport(u8(off + 6), off + 40, to)
        rest(to, 'padding')
      end

      # What an IP header's protocol or Next Header names, from +off+ to +to+.
      def transport(proto, off, to)
        case proto
        when UDP then udp(off, to)
        when ROUTING then routing(off, to)
        when ETHERNET then srv6(off, to)
        else
          @errors << "IP protocol #{proto} is not UDP, nor IPv6's Ethernet (143)"
          rest(off, 'data', to)
        end
      end

      # The IPv6 Routing header, RFC 8200 section 4.4: an SRH is one, of
      # routing type 4. Read past to its Next Header.
      def routing(off, to)
        return if short(off, 8, 'IPv6 Routing header')

        len = 8 + (u8(off + 1) * 8)
        return if short(off, len, 'IPv6 Routing header')

        kids = [f('next header', off, 1, u8(off), u8(off).to_s),
                f('header extension length', off + 1, 1, u8(off + 1), "#{u8(off + 1)}, #{len} octets"),
                f('routing type', off + 2, 1, u8(off + 2), u8(off + 2).to_s),
                f('segments left', off + 3, 1, u8(off + 3), u8(off + 3).to_s),
                f('type-specific data', off + 4, len - 4, hex(off + 4, len - 4))]
        @fields << f('IPv6 Routing header', off, len, nil, "type #{u8(off + 2)}, segments left #{u8(off + 3)}",
                     children: kids)
        transport(u8(off), off + len, to)
      end

      def udp(off, to)
        return if short(off, 8, 'UDP header')

        sport = u16(off)
        dport = u16(off + 2)
        kids = [f('source port', off, 2, sport, sport.to_s), f('destination port', off + 2, 2, dport, dport.to_s),
                f('length', off + 4, 2, u16(off + 4), u16(off + 4).to_s),
                f('checksum', off + 6, 2, u16(off + 6), format('0x%04x', u16(off + 6)))]
        @fields << f('UDP', off, 8, nil, "#{sport} > #{dport}", children: kids)
        unless dport == VXLAN_PORT
          @errors << "UDP port #{dport} is not VXLAN's #{VXLAN_PORT}"
          return rest(off + 8, 'data', to)
        end

        take(VXLAN::Packet.new(@b.byteslice(off + 8, [to, off + u16(off + 4)].min - off - 8)).to_capture(off + 8))
        rest([to, off + u16(off + 4)].min, 'data', to)
      end

      # The frame after an IPv6 header whose Next Header is 143, Ethernet
      # (RFC 8986 sections 4.9 and 10.1).
      def srv6(off, to)
        i = Capture.inner(@b.byteslice(off, to - off), off)
        @fields << i[:field] if to > off
        @errors.concat(i[:errors])
        src, dst = @v6
        @summary = "SRv6 #{src} > #{dst}: #{i[:summary]}"
      end

      def take(r)
        @fields.concat(r[:fields])
        @errors.concat(r[:errors])
        @summary = r[:summary]
      end

      def ip(off, len) = IPAddr.new_ntoh(@b.byteslice(off, len)).to_s
    end
  end
end
