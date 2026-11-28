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

root = File.expand_path('../..', __dir__)
$LOAD_PATH.unshift(root) unless $LOAD_PATH.include?(root)
$LOAD_PATH.unshift(ENV['DATALINK_LIB']) if ENV['DATALINK_LIB']

require 'test/unit'
require 'json'
require 'fileutils'
require 'rbconfig'

# VLANs on one trunk (docs/design/vlan-vni.md): vtep4rd's ports are the
# kernel's VLAN devices, one VNI each, against the kernel's own VXLAN, a
# device per VNI. In three namespaces of its own:
#
#   vl4A: vxlan100 (172.16.100.1) and vxlan200 (172.16.200.1), 10.9.1.1
#   vl4B: vtep4rd, 10.9.1.2; ports q0.100 in VNI 100, q0.200 in VNI 200
#   vl4H: the host on q0's peer q1: q1.100 (172.16.100.2), q1.200
#         (172.16.200.2), both MAC 02:00:00:00:02:02 as their parent's,
#         and q1.300 (172.16.30.2, MAC 02:00:00:00:03:03), a VLAN vtep4rd
#         does not serve
#
#   sudo DATALINK_LIB=~/datalink-socket/lib ruby -I. test/lab/vlan_test.rb
class Vlan_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  RUBY = RbConfig.ruby
  SOCK = "/tmp/vl4lab-#{Process.pid}.sock".freeze
  NS = %w[vl4A vl4B vl4H].freeze
  HOST = '02:00:00:00:02:02'
  OTHER = '02:00:00:00:03:03'

  def self.env
    ENV['DATALINK_LIB'] ? { 'DATALINK_LIB' => ENV['DATALINK_LIB'] } : {}
  end

  def self.sh(*argv)
    system(*argv, out: File::NULL, err: File::NULL)
  end

  def self.usable?
    return @usable unless @usable.nil?

    @usable = Process.uid.zero? && sh('ip', 'netns', 'add', 'vl4probe') && sh('ip', 'netns', 'del', 'vl4probe')
  end

  def self.startup
    return unless usable?

    NS.each { |n| sh('ip', 'netns', 'del', n) }
    NS.each { |n| sh('ip', 'netns', 'add', n) }
    ip = ->(*a) { sh('ip', *a) or raise "ip #{a.join(' ')} failed" }
    ip.('link', 'add', 'w0', 'netns', 'vl4A', 'type', 'veth', 'peer', 'name', 'w1', 'netns', 'vl4B')
    ip.('link', 'add', 'q0', 'netns', 'vl4B', 'type', 'veth', 'peer', 'name', 'q1', 'netns', 'vl4H')
    ip.('-n', 'vl4A', 'addr', 'add', '10.9.1.1/24', 'dev', 'w0')
    ip.('-n', 'vl4B', 'addr', 'add', '10.9.1.2/24', 'dev', 'w1')
    ip.('-n', 'vl4H', 'link', 'set', 'q1', 'address', HOST)
    { 'vl4A' => %w[w0 lo], 'vl4B' => %w[w1 q0 lo], 'vl4H' => %w[q1 lo] }.each do |n, links|
      links.each { |l| ip.('-n', n, 'link', 'set', l, 'up') }
    end
    [100, 200].each do |vni|
      ip.('-n', 'vl4A', 'link', 'add', "vxlan#{vni}", 'type', 'vxlan', 'id', vni.to_s, 'local', '10.9.1.1',
          'remote', '10.9.1.2', 'dstport', '4789')
      ip.('-n', 'vl4A', 'addr', 'add', "172.16.#{vni}.1/24", 'dev', "vxlan#{vni}")
      ip.('-n', 'vl4A', 'link', 'set', "vxlan#{vni}", 'up')
      ip.('-n', 'vl4B', 'link', 'add', 'link', 'q0', 'name', "q0.#{vni}", 'type', 'vlan', 'id', vni.to_s)
      ip.('-n', 'vl4B', 'link', 'set', "q0.#{vni}", 'up')
      ip.('-n', 'vl4H', 'link', 'add', 'link', 'q1', 'name', "q1.#{vni}", 'type', 'vlan', 'id', vni.to_s)
      ip.('-n', 'vl4H', 'addr', 'add', "172.16.#{vni}.2/24", 'dev', "q1.#{vni}")
      ip.('-n', 'vl4H', 'link', 'set', "q1.#{vni}", 'up')
    end
    ip.('-n', 'vl4H', 'link', 'add', 'link', 'q1', 'name', 'q1.300', 'address', OTHER, 'type', 'vlan', 'id', '300')
    ip.('-n', 'vl4H', 'addr', 'add', '172.16.30.2/24', 'dev', 'q1.300')
    ip.('-n', 'vl4H', 'link', 'set', 'q1.300', 'up')

    @dir = File.join(ENV['TMPDIR'] || '/tmp', "vl4lab-#{Process.pid}")
    FileUtils.mkdir_p(@dir)
    File.write(File.join(@dir, 'vtep4rd.yml'),
               "local: 10.9.1.2\nsocket: #{SOCK}\nvnis:\n" \
               "  - vni: 100\n    ports: [q0.100]\n    flood: [10.9.1.1]\n" \
               "  - vni: 200\n    ports: [q0.200]\n    flood: [10.9.1.1]\n")
    log = File.join(@dir, 'vtep4rd.log')
    @pid = spawn(env, 'ip', 'netns', 'exec', 'vl4B', RUBY, File.join(ROOT, 'exe/vtep4rd'),
                 '-f', File.join(@dir, 'vtep4rd.yml'), out: log, err: log)
    50.times { File.socket?(SOCK) ? break : sleep(0.1) }
    sleep 0.5
  end

  def self.shutdown
    return unless usable?

    Process.kill('TERM', @pid) rescue nil
    Process.wait(@pid) rescue nil
    NS.each { |n| sh('ip', 'netns', 'del', n) }
    FileUtils.rm_rf(@dir) if @dir
  end

  def self.dir
    @dir
  end

  def setup
    return if self.class.usable?

    flunk('VTEP4R_LAB_REQUIRED is set, and the lab tier needs root and ip netns') if ENV['VTEP4R_LAB_REQUIRED']
    omit('the lab tier needs root and ip netns')
  end

  def in_ns(ns, *argv)
    IO.popen(['ip', 'netns', 'exec', ns, *argv], err: %i[child out], &:read)
  end

  def cli(*args)
    JSON.parse(IO.popen(self.class.env, [RUBY, File.join(ROOT, 'exe/vtep4r-cli'), '-s', SOCK, *args], &:read))
  end

  def macs(vni)
    cli('show.macs', "vni=#{vni}").to_h { |m| [m['mac'], [m['type'], m['port'] || m['vtep']]] }
  end

  # Each VLAN crosses to its own VNI, both ways.
  def test_each_vlan_pings_across_its_own_vni
    assert_match(/2 received/, in_ns('vl4H', 'ping', '-c', '2', '-W', '2', '172.16.100.1'))
    assert_match(/2 received/, in_ns('vl4H', 'ping', '-c', '2', '-W', '2', '172.16.200.1'))
    assert_match(/2 received/, in_ns('vl4A', 'ping', '-c', '2', '-W', '2', '172.16.200.2'))
  end

  # The host's one MAC is in both VNIs, each on its own VLAN device, and
  # the kernel's two VXLAN devices behind its address.
  def test_one_mac_in_two_vnis_on_their_own_ports
    in_ns('vl4H', 'ping', '-c', '1', '-W', '2', '172.16.100.1')
    in_ns('vl4H', 'ping', '-c', '1', '-W', '2', '172.16.200.1')
    assert_equal ['local', 'q0.100'], macs(100)[HOST]
    assert_equal ['local', 'q0.200'], macs(200)[HOST]
    [100, 200].each do |vni|
      kernel = JSON.parse(in_ns('vl4A', 'ip', '-j', 'link', 'show', "vxlan#{vni}"))[0]['address']
      assert_equal ['remote', '10.9.1.1'], macs(vni)[kernel], "vxlan#{vni}'s #{kernel} in vni #{vni}"
      refute macs(300 - vni).key?(kernel), "vxlan#{vni}'s MAC in the other VNI"
    end
  end

  # VLAN 300 has no device on vtep4rd's side: the kernel drops its frames
  # before vtep4rd's sockets, so no VNI learns its MAC.
  def test_a_vlan_with_no_device_is_never_bridged
    in_ns('vl4H', 'ping', '-c', '2', '-W', '1', '172.16.30.1')
    refute macs(100).key?(OTHER)
    refute macs(200).key?(OTHER)
    assert_match(/2 received/, in_ns('vl4H', 'ping', '-c', '2', '-W', '2', '172.16.100.1'))
  end

  # The owner's rule against the kernel's own /sys: a file with q0 and
  # q0.100 is refused at start, in one line.
  def test_a_parent_and_its_vlan_device_are_refused_at_start
    file = File.join(self.class.dir, 'both.yml')
    File.write(file, "local: 10.9.1.2\nsocket: #{SOCK}.both\nvnis:\n" \
                     "  - vni: 100\n    ports: [q0.100]\n  - vni: 300\n    ports: [q0]\n")
    out = IO.popen(self.class.env, ['ip', 'netns', 'exec', 'vl4B', RUBY, File.join(ROOT, 'exe/vtep4rd'), '-f', file],
                   err: %i[child out], &:read)
    assert_equal 1, $?.exitstatus
    assert_equal "vtep4rd: port q0 is below q0.100: a parent and its VLAN devices are not both ports\n", out
  end
end
