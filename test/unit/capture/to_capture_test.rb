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
require 'vtep4r'
require 'test/support/capture_check'

# to_capture on the codec's classes: every field's offset, length and
# value against encode's octets, the bit fields against their masks, and
# every fault of both catalogs read with its finding (routescope
# docs/design/vtep-capture.md).
class To_Capture_Test < Test::Unit::TestCase
  include Capture_Check

  # An ARP request from h1, as the kernel's fixture carries it.
  ARP = ['ffffffffffff' '020000000101' '0806' '0001080006040001' '020000000101' 'ac106401' '000000000000' 'ac106402']
        .pack('H*')

  def test_a_header
    h = VXLAN::Header.new(vni: 100, flags: 0x0c, reserved1: 0xabcdef, reserved2: 1)
    f = h.to_capture(42)
    assert_equal ['VXLAN', 42, 8, 'flags [I] (0x0c), vni 100'], f.values_at(:name, :offset, :length, :show)
    assert_equal ['flags', 'reserved', 'VNI', 'reserved'], f[:children].map { _1[:name] }
    assert_equal [['I', 1, 'set'], ['R', 0x04, '0x04']], f[:children][0][:children].map { _1.values_at(:name, :value, :show) }
    assert_covers h.encode, [f], 42
    assert_equal 'clear', VXLAN::Header.new(vni: 100, flags: 0).to_capture[:children][0][:children][0][:show]
  end

  def test_a_packet_with_an_arp_inside
    pk = VXLAN::Packet.new(VXLAN::Header.new(100), ARP)
    r = pk.to_capture(42)
    assert_equal ['VXLAN', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_equal [50, 42], r[:fields][1].values_at(:offset, :length)
    assert_equal ['Ethernet', 'ARP'], r[:fields][1][:children].map { _1[:name] }
    assert_equal 'VXLAN, flags [I] (0x08), vni 100: 02:00:00:00:01:01 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), ' \
                 'length 42: ARP, Request who-has 172.16.100.2 tell 172.16.100.1', r[:summary]
    assert_equal [], r[:errors]
    assert_covers pk.encode, r[:fields], 42
  end

  def test_every_vxlan_fault_is_read_with_its_finding
    VXLAN::Fault.names.each do |name|
      octets = VXLAN::Fault.wire(name, vni: 100)
      pk = VXLAN::Packet.new(octets)
      r = pk.to_capture(42)
      assert_covers octets, r[:fields], 42
      pk.errors.each { |finding| assert(r[:errors].any? { _1.start_with?("#{finding.name}:") }, "#{name}: #{finding.name}") }
      assert_equal pk.errors.empty?, r[:errors].empty?, name
    end
  end

  def test_a_label_and_a_control_word
    l = VXLAN::Mpls::Label.new(label: 25_001, tc: 5, s: 1, ttl: 63)
    f = l.to_capture(14)
    assert_equal ['label stack entry', 'label 25001, tc 5, [S], ttl 63'], f.values_at(:name, :show)
    assert_equal [25_001, 5, 1, 63], f[:children].map { _1[:value] }
    assert_covers l.encode, [f], 14
    assert_equal '2 (IPv6 explicit null)', VXLAN::Mpls::Label.new(2).to_capture[:children][0][:show]

    cw = VXLAN::Mpls::ControlWord.new(nibble: 1, flags: 2, frg: 3, length: 4, sequence: 5)
    f = cw.to_capture(22)
    assert_equal ['first nibble', 'flags', 'FRG', 'length', 'sequence number'], f[:children].map { _1[:name] }
    assert_equal [1, 2, 3, 4, 5], f[:children].map { _1[:value] }
    assert_covers cw.encode, [f], 22
  end

  def test_an_mpls_packet_with_an_arp_inside
    pk = VXLAN::Mpls::Packet.new([16_002, 25_001], VXLAN::Mpls::ControlWord.new, ARP)
    r = pk.to_capture(14)
    assert_equal ['MPLS', 'control word', 'Inner frame'], r[:fields].map { _1[:name] }
    assert_equal [[14, 8], [22, 4], [26, 42]], r[:fields].map { _1.values_at(:offset, :length) }
    assert_equal ['16002, 25001', '0x00000000'], r[:fields].first(2).map { _1[:show] }
    assert_match(/\AMPLS \(label 16002, tc 0, ttl 64\) \(label 25001, tc 0, \[S\], ttl 64\): control word 0x00000000: 02:00:00:00:01:01 > ff:ff:ff:ff:ff:ff, ethertype ARP/,
                 r[:summary])
    assert_equal [], r[:errors]
    assert_covers pk.encode, r[:fields], 14
  end

  # RFC 4385 section 2: a pseudowire's packet never starts with 4 or 6,
  # so one that does is IP, an SR or L3VPN packet on the same link.
  def test_ip_inside_is_shown_as_octets_with_no_error
    ip = ['4500001c0000000040010000' 'c0000201' 'c0000202' '0800f7ff00000000'].pack('H*')
    [4, 6].each do |v|
      payload = v == 4 ? ip : ip.dup.tap { _1.setbyte(0, 0x60) }
      pk = VXLAN::Mpls::Packet.new(VXLAN::Mpls::Label.new(label: 24_000, s: 1).encode + payload)
      r = pk.to_capture(14)
      assert_equal ['MPLS', "IPv#{v} packet"], r[:fields].map { _1[:name] }
      assert_equal 'MPLS (label 24000, tc 0, [S], ttl 64): IP inside', r[:summary]
      assert_equal [], r[:errors]
      assert_covers pk.encode, r[:fields], 14
    end
  end

  # control_word_nibble sends a first nibble of 4, as IPv4: on the wire
  # it is an IP packet under one label, so a capture, which cannot know
  # the labels a VTEP gave out, shows it as IP inside.
  def test_every_mpls_fault_is_read_with_its_finding
    VXLAN::Mpls::Fault.names.each do |name|
      octets = VXLAN::Mpls::Fault.wire(name, label: 25_001)
      pk = VXLAN::Mpls::Packet.new(octets)
      r = pk.to_capture(14)
      assert_covers octets, r[:fields], 14
      assert_equal name == :control_word_nibble, r[:summary].end_with?(': IP inside'), name
      next if name == :control_word_nibble

      pk.errors.each { |finding| assert(r[:errors].any? { _1.start_with?("#{finding.name}:") }, "#{name}: #{finding.name}") }
      assert_equal pk.errors.empty?, r[:errors].empty?, name
    end
  end
end
