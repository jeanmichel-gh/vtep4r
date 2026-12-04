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
require 'fileutils'
require 'tmpdir'
require 'io/wait'
require 'rbconfig'
require 'ipaddr'

# EVPN over SRv6 against the kernel: bgp4r docs/design/evpn-srv6.md's
# measurements as tests, with vtep4rd, the real program, on both PEs. Five
# network namespaces:
#
#   vs6H1 --- vs6A ----------- vs6P ----------- vs6B --- vs6H2
#   host 1    pe1 vtep4rd      IPv6 routing     pe2 vtep4rd  host 2
#             fc00:0:1::1                       fc00:0:2::1
#
# Each PE's locator is its /48. Each PE's two SIDs are in its kernel's
# local table, `ip -6 route replace local SID dev lo`, as bgp4rd will put
# them; the kernel has no End.DT2U or End.DT2M, so it hands the packet up
# and vtep4rd's raw socket reads it. P is plain IPv6 forwarding: nothing
# in the core knows SRv6.
#
# Root and ip netns, else it omits itself; VTEP4R_LAB_REQUIRED makes
# that a failure, as kernel_test.rb.
class Srv6_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  RUBY = RbConfig.ruby
  NS = %w[vs6H1 vs6A vs6P vs6B vs6H2].freeze
  SOCK = { 'vs6A' => "/tmp/vs6A-#{Process.pid}.sock", 'vs6B' => "/tmp/vs6B-#{Process.pid}.sock" }.freeze
  PE1 = 'fc00:0:1::1'
  PE2 = 'fc00:0:2::1'
  SIDS = { 'vs6A' => %w[fc00:0:1:e002:: fc00:0:1:e003::], 'vs6B' => %w[fc00:0:2:e002:: fc00:0:2:e003::] }.freeze

  def self.sh(*argv)
    system(*argv, out: File::NULL, err: File::NULL)
  end

  def self.usable?
    return @usable unless @usable.nil?

    @usable = Process.uid.zero? && sh('ip', 'netns', 'add', 'vs6probe') && sh('ip', 'netns', 'del', 'vs6probe')
  end

  def self.env
    ENV['DATALINK_LIB'] ? { 'DATALINK_LIB' => ENV['DATALINK_LIB'] } : {}
  end

  def self.startup
    return unless usable?

    NS.each { |n| sh('ip', 'netns', 'del', n) }
    NS.each { |n| sh('ip', 'netns', 'add', n) }
    ip = ->(*a) { sh('ip', *a) or raise "ip #{a.join(' ')} failed" }
    [%w[h1 vs6H1 ah vs6A], %w[a0 vs6A p0 vs6P], %w[p1 vs6P b0 vs6B], %w[bh vs6B h2 vs6H2]].each do |a, an, b, bn|
      ip.('link', 'add', a, 'netns', an, 'type', 'veth', 'peer', 'name', b, 'netns', bn)
    end
    { 'vs6H1' => %w[h1 lo], 'vs6A' => %w[ah a0 lo], 'vs6P' => %w[p0 p1 lo], 'vs6B' => %w[b0 bh lo], 'vs6H2' => %w[h2 lo] }.each do |n, ls|
      ls.each { |l| ip.('-n', n, 'link', 'set', l, 'up') }
    end
    ip.('-n', 'vs6H1', 'link', 'set', 'h1', 'address', '02:00:00:00:01:01')
    ip.('-n', 'vs6H2', 'link', 'set', 'h2', 'address', '02:00:00:00:01:02')
    ip.('-n', 'vs6H1', 'addr', 'add', '172.16.100.1/24', 'dev', 'h1')
    ip.('-n', 'vs6H2', 'addr', 'add', '172.16.100.2/24', 'dev', 'h2')
    ip.('-n', 'vs6A', 'addr', 'add', "#{PE1}/128", 'dev', 'lo')
    ip.('-n', 'vs6B', 'addr', 'add', "#{PE2}/128", 'dev', 'lo')
    ip.('-n', 'vs6A', 'addr', 'add', 'fc00:a::1/64', 'dev', 'a0', 'nodad')
    ip.('-n', 'vs6P', 'addr', 'add', 'fc00:a::2/64', 'dev', 'p0', 'nodad')
    ip.('-n', 'vs6P', 'addr', 'add', 'fc00:b::1/64', 'dev', 'p1', 'nodad')
    ip.('-n', 'vs6B', 'addr', 'add', 'fc00:b::2/64', 'dev', 'b0', 'nodad')
    sh('ip', 'netns', 'exec', 'vs6P', 'sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1') or raise 'forwarding on P'
    ip.('-n', 'vs6P', '-6', 'route', 'add', 'fc00:0:1::/48', 'via', 'fc00:a::1')
    ip.('-n', 'vs6P', '-6', 'route', 'add', 'fc00:0:2::/48', 'via', 'fc00:b::2')
    ip.('-n', 'vs6A', '-6', 'route', 'add', 'fc00:0:2::/48', 'via', 'fc00:a::2')
    ip.('-n', 'vs6B', '-6', 'route', 'add', 'fc00:0:1::/48', 'via', 'fc00:b::1')
    SIDS.each { |ns, sids| sids.each { |s| ip.('-n', ns, '-6', 'route', 'replace', 'local', s, 'dev', 'lo') } }

    @dir = File.join(ENV['TMPDIR'] || '/tmp', "vs6lab-#{Process.pid}")
    FileUtils.mkdir_p(@dir)
    @pids = { 'vs6A' => [PE1, 'ah', '127.0.0.1'], 'vs6B' => [PE2, 'bh', '127.0.0.2'] }.map do |ns, (source, port, local)|
      u, b = SIDS[ns]
      file = File.join(@dir, "#{ns}.yml")
      File.write(file, "local: #{local}\nsocket: #{SOCK[ns]}\nsrv6: { source: '#{source}' }\nvnis:\n  - vni: 100\n" \
                       "    ports: [#{port}]\n    mode: evpn\n    encap: srv6\n    sids: { unicast: '#{u}', bum: '#{b}' }\n")
      log = File.join(@dir, "#{ns}.log")
      spawn(env, 'ip', 'netns', 'exec', ns, RUBY, File.join(ROOT, 'exe', 'vtep4rd'), '-f', file, out: log, err: log)
    end
    50.times { SOCK.values.all? { |s| File.socket?(s) } ? break : sleep(0.1) }
  end

  def self.shutdown
    return unless usable?

    Array(@pids).each { |p| Process.kill('TERM', p) rescue nil }
    Array(@pids).each { |p| Process.wait(p) rescue nil }
    NS.each { |n| sh('ip', 'netns', 'del', n) }
    FileUtils.rm_rf(@dir) if @dir
  end

  def setup
    unless self.class.usable?
      flunk('VTEP4R_LAB_REQUIRED is set, and the lab tier needs root and ip netns') if ENV['VTEP4R_LAB_REQUIRED']
      omit('the lab tier needs root and ip netns')
    end
    # What bgp4rd would set from each other's type 3 and type 2 routes.
    cli('vs6A', 'vni.flood.add', 'vni=100', "vtep=#{PE2}", 'sid=fc00:0:2:e003::')
    cli('vs6B', 'vni.flood.add', 'vni=100', "vtep=#{PE1}", 'sid=fc00:0:1:e003::')
    cli('vs6A', 'mac.add', 'vni=100', 'mac=02:00:00:00:01:02', "vtep=#{PE2}", 'sid=fc00:0:2:e002::')
    cli('vs6B', 'mac.add', 'vni=100', 'mac=02:00:00:00:01:01', "vtep=#{PE1}", 'sid=fc00:0:1:e002::')
  end

  def cli(ns, *args)
    JSON.parse(IO.popen(self.class.env, [RUBY, File.join(ROOT, 'exe/vtep4r-cli'), '-s', SOCK.fetch(ns), *args], &:read))
  end

  def in_ns(ns, *argv)
    IO.popen(['ip', 'netns', 'exec', ns, *argv], err: %i[child out], &:read)
  end

  def ping(ns, to, size: nil)
    system('ip', 'netns', 'exec', ns, 'ping', '-c1', '-W2', *(['-M', 'do', '-s', size.to_s] if size), to,
           out: File::NULL, err: File::NULL)
  end

  def wait_for(seconds = 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until (v = yield)
      flunk('not within the deadline') if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.1
    end
    v
  end

  # The frames tcpdump wrote in +ns+ on +dev+ while the block ran, as in
  # mpls_test.rb.
  def capture(ns, dev, filter = 'ip6 proto 143')
    pcap = File.join(Dir.tmpdir, "vs6-#{Process.pid}-#{rand(1 << 20)}.pcap")
    r, w = IO.pipe
    pid = spawn('ip', 'netns', 'exec', ns, 'tcpdump', '-U', '-i', dev, '-w', pcap, filter, out: File::NULL, err: w)
    w.close
    said = []
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 10
    until said.last&.include?('listening on')
      left = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      line = left.positive? && r.wait_readable(left) && r.gets
      flunk("tcpdump in #{ns} on #{dev} did not start: #{said.join.strip.inspect}") unless line
      said << line
    end
    yield
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    sleep 0.1 until File.size?(pcap).to_i > 24 || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
    sleep 0.5
    Process.kill('INT', pid)
    Process.wait(pid)
    r.close
    data = File.binread(pcap)
    frames = []
    at = 24
    while at + 16 <= data.bytesize
      len = data.byteslice(at + 8, 4).unpack1('V')
      frames << data.byteslice(at + 16, len)
      at += 16 + len
    end
    frames
  ensure
    File.delete(pcap) if pcap && File.exist?(pcap)
  end

  def ip6(octets)
    IPAddr.new_ntoh(octets).to_s
  end

  def test_pings_cross_both_ways
    assert wait_for(8) { ping('vs6H1', '172.16.100.2') }
    assert ping('vs6H2', '172.16.100.1')
  end

  # The spec's gate: on P's link from pe1, an IPv6 packet from pe1 to
  # pe2's End.DT2U SID, Next Header 143 (RFC 8986 section 10.1), no SRH,
  # and h1's frame whole as its payload.
  def test_what_p_sees
    wait_for(8) { ping('vs6H1', '172.16.100.2') }
    frames = capture('vs6P', 'p0') { ping('vs6H1', '172.16.100.2') }
    request = frames.find { |f| f.byteslice(54, 12).unpack1('H*') == '020000000102' '020000000101' }
    assert_not_nil request, "frames seen: #{frames.map { |f| ip6(f.byteslice(38, 16)) }.inspect}"
    assert_equal '86dd', request.byteslice(12, 2).unpack1('H*')
    assert_equal 143, request.getbyte(20), 'Next Header: Ethernet, so no SRH'
    assert_equal [PE1, 'fc00:0:2:e002::'], [ip6(request.byteslice(22, 16)), ip6(request.byteslice(38, 16))]
    assert_equal request.byteslice(18, 2).unpack1('n'), request.bytesize - 54, 'the payload is the frame'
  end

  # The type 3 route alone carries BUM: the ARP request goes to the far
  # End.DT2M SID, the reply to the End.DT2U one.
  def test_each_pe_counts_its_two_sids
    wait_for(8) { ping('vs6H1', '172.16.100.2') }
    c = cli('vs6B', 'show.counters')['sids']
    assert_operator c['fc00:0:2:e002::']['rx'], :>, 0
    assert_operator c['fc00:0:2:e003::']['rx'], :>, 0, 'a broadcast reached the End.DT2M SID'
    assert_equal({ 'fc00:0:1:e002::' => 'unicast', 'fc00:0:1:e003::' => 'bum' }, cli('vs6A', 'show.sids').to_h { |r| [r['sid'], r['kind']] })
  end

  # IPV6_PMTUDISC_DO: 40 octets of IPv6 and 14 of Ethernet over the
  # host's IPv4 packet must fit a0's 1500. A ping of 1418 octets is a
  # packet of 1500; one octet more is dropped, too_big, and nothing is
  # fragmented.
  def test_a_frame_one_octet_too_large_is_dropped_not_fragmented
    wait_for(8) { ping('vs6H1', '172.16.100.2') }
    assert ping('vs6H1', '172.16.100.2', size: 1418)
    before = cli('vs6A', 'show.counters')['drops']['too_big'].to_i
    frames = capture('vs6P', 'p0', 'ip6') { refute ping('vs6H1', '172.16.100.2', size: 1419) }
    assert_equal before + 1, cli('vs6A', 'show.counters')['drops']['too_big'].to_i
    assert_empty frames.select { |f| f.getbyte(20) == 44 }, 'no fragment header'
    assert frames.none? { |f| f.bytesize > 1514 }
  end

  # Next Header 143 to an address of pe2 that is no SID of its: the
  # kernel delivers it, and vtep4rd drops it as unknown_sid.
  def test_a_frame_to_no_sid_of_ours_is_dropped
    before = cli('vs6B', 'show.counters')['drops']['unknown_sid'].to_i
    script = 'require "vxlan/vtep/srv6_edge"; VXLAN::Vtep::Srv6Socket.new(ARGV[0]).send(["ffffffffffff020000000909" + "88b5" + "00" * 46].pack("H*"), ARGV[1])'
    in_ns('vs6A', RUBY, '-I', ROOT, '-e', script, PE1, PE2)
    assert_equal before + 1, wait_for { (n = cli('vs6B', 'show.counters')['drops']['unknown_sid'].to_i) > before && n }
  end

  # show.transport: the kernel's route to each remote SID.
  def test_show_transport_has_the_route_to_each_remote_sid
    rows = wait_for { (r = cli('vs6A', 'show.transport')).size == 2 && r }
    assert_equal [{ 'encap' => 'srv6', 'pe' => PE2, 'sid' => 'fc00:0:2:e002::', 'prefix' => 'fc00:0:2::/48', 'gateway' => 'fc00:a::2',
                    'dev' => 'a0', 'error' => nil },
                  { 'encap' => 'srv6', 'pe' => PE2, 'sid' => 'fc00:0:2:e003::', 'prefix' => 'fc00:0:2::/48', 'gateway' => 'fc00:a::2',
                    'dev' => 'a0', 'error' => nil }],
                 rows.map { |r| r.except('since') }
  end
end
