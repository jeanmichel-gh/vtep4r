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

require 'test/unit'
require 'json'
require 'open3'
require 'rbconfig'
require 'stringio'
require 'tmpdir'
require 'vtep4r'
require 'vxlan/capture'
require 'test/support/capture_check'

# vtep4r capture on pcap files: the JSON lines routescope reads, for the
# three forms vtep4rd puts on the core (routescope
# docs/design/vtep-capture.md). No privileges: tcpdump only reads.
class Capture_Test < Test::Unit::TestCase
  include Capture_Check

  ROOT = File.expand_path('../..', __dir__)
  FIXTURE = File.join(ROOT, 'test/fixtures/kernel-vxlan.pcap')

  MAC_A = ['265cf682f0b4'].pack('H*')
  MAC_B = ['e6f5f53491a7'].pack('H*')
  # An ARP request from h1, the frame inside.
  ARP = ['ffffffffffff' '020000000101' '0806' '0001080006040001' '020000000101' 'ac106401' '000000000000' 'ac106402']
        .pack('H*')
  SRC6 = ['fc000000000100000000000000000001'].pack('H*')
  SID6 = ['fc0000000002e0020000000000000000'].pack('H*')

  def eth(type, payload) = MAC_A + MAC_B + [type].pack('n') + payload

  def ipv4(proto, payload)
    [0x45, 0, 20 + payload.bytesize, 1, 0, 64, proto, 0].pack('CCnnnCCn') + [10, 9, 0, 1, 10, 9, 0, 2].pack('C8') + payload
  end

  def ipv6(next_header, payload) = [0x6000_0000, payload.bytesize, next_header, 64].pack('NnCC') + SRC6 + SID6 + payload

  def udp(dport, payload) = [40_000, dport, 8 + payload.bytesize, 0].pack('n4') + payload

  def vxlan(inner = ARP) = VXLAN::Packet.new(VXLAN::Header.new(100), inner).encode

  def mpls(inner = ARP) = VXLAN::Mpls::Packet.new([16_002, 25_001], VXLAN::Mpls::ControlWord.new, inner).encode

  def dissect(frame, link: 'ethernet') = VXLAN::Capture::Dissect.new(frame, link: link).to_h

  def pcap(frames, link: 1)
    [0xa1b2c3d4, 2, 4, 0, 0, 65_535, link].pack('VvvVVVV') +
      frames.map { [1_700_000_000, 0, _1.bytesize, _1.bytesize].pack('V4') + _1 }.join
  end

  def run_on(bytes)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'c.pcap')
      File.binwrite(path, bytes)
      out = StringIO.new
      status = VXLAN::Capture.run(['capture', '-r', path], out: out)
      [status, out.string.lines.map { JSON.parse(_1) }]
    end
  end

  def test_the_kernels_vxlan
    status, lines = run_on(File.binread(FIXTURE))
    assert_equal 0, status
    assert_equal({ 'interface' => nil, 'link' => 'ethernet', 'filter' => VXLAN::Capture::FILTER, 'unit' => 'frame' },
                 lines.first['capture'].except('file'))
    got = lines.drop(1).map { _1['packet'] }
    assert_equal (1..7).to_a, got.map { _1['seq'] }
    assert(got.all? { _1['summary'].start_with?('VXLAN, flags [I] (0x08), vni 100: ') })
    assert_equal [[]] * 7, got.map { _1['errors'] }
    assert_equal [%w[Ethernet IPv4 UDP VXLAN Inner\ frame]] * 7, got.map { |p| p['fields'].map { _1['name'] } }
    assert_match(/: ARP, Request who-has 172\.16\.100\.2 tell 172\.16\.100\.1\z/, got[1]['summary'])
  end

  def test_every_field_covers_its_frame
    frames = [eth(0x0800, ipv4(17, udp(4789, vxlan))), eth(0x8847, mpls), eth(0x86dd, ipv6(143, ARP)),
              eth(0x86dd, ipv6(17, udp(4789, vxlan)))]
    frames.each { |f| assert_covers f, dissect(f)[:fields] }
  end

  def test_mpls
    r = dissect(eth(0x8847, mpls))
    assert_equal ['Ethernet', 'MPLS', 'control word', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_match(/\AMPLS \(label 16002, tc 0, ttl 64\) \(label 25001, tc 0, \[S\], ttl 64\): control word 0x00000000: /,
                 r[:summary])
    assert_equal [], r[:errors]
  end

  def test_srv6
    r = dissect(eth(0x86dd, ipv6(143, ARP)))
    assert_equal ['Ethernet', 'IPv6', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_equal 'SRv6 fc00:0:1::1 > fc00:0:2:e002::: 02:00:00:00:01:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), ' \
                 'length 42: ARP, Request who-has 172.16.100.2 tell 172.16.100.1', r[:summary]
    assert_equal [], r[:errors]
  end

  # RFC 8200 section 4.4: a Routing header, here an SRH of one segment, is
  # read past to its Next Header.
  def test_srv6_through_a_routing_header
    srh = [143, 2, 4, 0, 0, 0, 0].pack('CCCCCCn') + SID6
    frame = eth(0x86dd, ipv6(43, srh + ARP))
    r = dissect(frame)
    assert_equal ['Ethernet', 'IPv6', 'IPv6 Routing header', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_equal 'type 4, segments left 0', r[:fields][2][:show]
    assert_match(/\ASRv6 fc00:0:1::1 > fc00:0:2:e002::: /, r[:summary])
    assert_covers frame, r[:fields]
  end

  def test_a_tagged_core_link_and_linux_cooked_capture
    tagged = MAC_A + MAC_B + [0x8100, 100, 0x0800].pack('n3') + ipv4(17, udp(4789, vxlan))
    r = dissect(tagged)
    assert_equal 'VLAN 100', r[:fields][0][:children][2][:show]
    assert_equal [], r[:errors]
    assert_covers tagged, r[:fields]

    sll = [0, 1, 6].pack('nnn') + MAC_A + "\0\0".b + [0x8100].pack('n') + [100, 0x8847].pack('nn') + mpls
    r = dissect(sll, link: 'sll')
    assert_equal ['Linux cooked capture', 'VLAN', 'MPLS', 'control word', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_equal [], r[:errors]
    assert_covers sll, r[:fields]
  end

  def test_padding_after_a_short_ip_packet
    frame = eth(0x8847, mpls)
    vx = eth(0x0800, ipv4(17, udp(4789, VXLAN::Header.new(100).encode + ARP.byteslice(0, 14)))) + ("\0".b * 4)
    r = dissect(vx)
    assert_equal 'padding', r[:fields].last[:name]
    assert_covers vx, r[:fields]
    assert_covers frame, dissect(frame)[:fields]
  end

  def test_what_is_not_a_vteps
    r = dissect(eth(0x0806, ARP.byteslice(14..)))
    assert_equal 'not a VTEP packet', r[:summary]
    assert_equal ['ethertype 0x0806 is not IPv4, IPv6 or MPLS'], r[:errors]
    r = dissect(eth(0x0800, ipv4(17, udp(53, 'x' * 12))))
    assert_equal ["UDP port 53 is not VXLAN's 4789"], r[:errors]
    r = dissect(eth(0x0800, ipv4(1, 'x' * 8)))
    assert_equal ['IP protocol 1 is not UDP, nor IPv6\'s Ethernet (143)'], r[:errors]
    r = dissect(eth(0x0800, ipv4(17, '')).byteslice(0, 20))
    assert_equal ['IPv4 header: needs 20 octets, the frame has 6 after octet 14'], r[:errors]
    assert_equal ['Ethernet', 'data'], r[:fields].map { _1[:name] }
  end

  def test_a_fault_reports_its_finding
    r = dissect(eth(0x0800, ipv4(17, udp(4789, VXLAN::Fault.wire(:no_i_flag, vni: 100)))))
    assert_equal 1, r[:errors].size
    assert_match(/\Ano_i_flag: /, r[:errors].first)
  end

  def test_an_error_line
    status, lines = run_on('not a pcap file at all, no')
    assert_equal 1, status
    assert_match(/not a pcap stream/, lines.first['error'])
    assert_equal 'link type 101 is not supported', run_on(pcap([], link: 101))[1].first['error']
  end

  def test_tcpdump_on_any_takes_linux_cooked_v1
    argv = VXLAN::Capture.tcpdump(interface: 'any', filter: VXLAN::Capture::FILTER)
    assert_equal ['-y', 'LINUX_SLL'], argv[argv.index('-y'), 2]
    assert_not_include VXLAN::Capture.tcpdump(interface: 'eth1', filter: VXLAN::Capture::FILTER), '-y'
    assert_equal VXLAN::Capture::FILTER.split, argv.last(VXLAN::Capture::FILTER.split.size)
  end

  # Each packet as it comes, not after libpcap's buffer timeout, which
  # held one on "any" for 1.09 s.
  def test_tcpdump_hands_each_packet_on_at_once
    %w[any eth1].each do |iface|
      argv = VXLAN::Capture.tcpdump(interface: iface, filter: VXLAN::Capture::FILTER)
      assert_include argv, '--immediate-mode'
      assert_include argv, '-U'
    end
  end

  # The default filter as tcpdump runs it, on Ethernet and on Linux cooked
  # capture v1, what "any" gives: reading a pcap with -r skips tcpdump, so
  # these frames go through it first. Skipped where tcpdump is not
  # installed.
  def tcpdump
    found = ENV['PATH'].split(':').map { File.join(_1, 'tcpdump') }.find { File.executable?(_1) }
    found ||= ['/usr/sbin/tcpdump', '/usr/bin/tcpdump'].find { File.executable?(_1) }
    found or omit 'tcpdump is not installed'
  end

  def kept(bytes)
    # stdin and stdout: some hosts' AppArmor keeps tcpdump from files.
    out, err, status = Open3.capture3(tcpdump, '-r', '-', '-w', '-', *VXLAN::Capture::FILTER.split,
                                      stdin_data: bytes, binmode: true)
    assert status.success?, err
    Datalink::Capture::Pcap.new(StringIO.new(out)).each.map(&:data)
  end

  def test_the_filter_keeps_the_three_forms
    keep = [ipv4(17, udp(4789, vxlan)), ipv6(17, udp(4789, vxlan)), ipv6(143, ARP)]
    drop = [ipv4(1, 'x' * 8), ipv4(17, udp(53, 'x' * 12)), ipv6(17, udp(53, 'x' * 12))]
    types = ->(p) { p.getbyte(0) >> 4 == 6 ? 0x86dd : 0x0800 }
    ether = keep.map { eth(types.(_1), _1) } + [eth(0x8847, mpls)]
    others = drop.map { eth(types.(_1), _1) } + [eth(0x0806, ARP.byteslice(14..))]
    assert_equal ether, kept(pcap(ether + others))

    cooked = ->(type, p) { [0, 1, 6].pack('nnn') + MAC_A + "\0\0".b + [type].pack('n') + p }
    sll = keep.map { cooked.(types.(_1), _1) } + [cooked.(0x8847, mpls)]
    sll_others = drop.map { cooked.(types.(_1), _1) } + [cooked.(0x0806, ARP.byteslice(14..))]
    assert_equal sll, kept(pcap(sll + sll_others, link: 113))
  end

  def test_the_umbrella
    exe = File.join(ROOT, 'exe/vtep4r')
    out, status = Open3.capture2(RbConfig.ruby, exe, 'version')
    assert status.success?
    assert_equal "vtep4r #{VXLAN::VERSION}\n", out
    out, status = Open3.capture2(RbConfig.ruby, exe, 'capture', '-r', FIXTURE)
    assert status.success?
    assert_equal 8, out.lines.size
    assert_equal 'ethernet', JSON.parse(out.lines.first)['capture']['link']
    _, err, status = Open3.capture3(RbConfig.ruby, exe, 'nonsense')
    assert_equal 2, status.exitstatus
    assert_match(/unknown command nonsense/, err)
  end
end
