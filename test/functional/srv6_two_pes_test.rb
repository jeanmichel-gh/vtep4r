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
require 'vtep4r'
require 'vxlan/daemon/vtepd'
require 'vxlan/daemon/api'
require 'datalink/backends/loopback'

# Two vtep4rd as EVPN-over-SRv6 PEs in one process, with every thread
# they run: each a host on its own loopback wire, and the two on an
# in-memory SRv6 fabric that takes a SID to the PE whose locator holds
# it, as the kernel's routes would. test/lab/srv6_test.rb runs the real
# raw socket.
#
#   h1 --wire1-- [pe1 fc00:0:1::1] ==srv6== [pe2 fc00:0:2::1] --wire2-- h2
#
# pe1 gave End.DT2U fc00:0:1:e002:: and End.DT2M fc00:0:1:e003::, pe2
# the same under fc00:0:2::/48.
class Srv6_two_pes_Test < Test::Unit::TestCase
  include VXLAN

  H1 = '020000000101'
  H2 = '020000000102'
  PE1 = 'fc00:0:1::1'
  PE2 = 'fc00:0:2::1'

  # Answers each SID's route as `ip -6 route get fibmatch` would.
  class FakeTransport
    attr_accessor :error

    def resolve(pe)
      VXLAN::Vtep::Transport::Hop.new(pe, nil, nil, nil, nil, nil, nil, 'not an MPLS PE')
    end

    def resolve_sid(pe, sid)
      VXLAN::Vtep::Transport::SidRoute.new(pe, sid, 'fc00:0:2::/48', 'fc00:12::2', 'ab', @error)
    end
  end

  def frame(dst, src, tag = '00')
    [dst + src + '88b5' + tag * 46].pack('H*')
  end

  def setup
    @now = 1000.0
    fabric = Vtep::MemorySrv6::Fabric.new
    w1 = Datalink::Backends::Loopback::Wire.new
    w2 = Datalink::Backends::Loopback::Wire.new
    @e1 = Vtep::MemorySrv6.new(PE1, 'fc00:0:1::/48', fabric)
    @e2 = Vtep::MemorySrv6.new(PE2, 'fc00:0:2::/48', fabric)
    @t1 = FakeTransport.new
    @pe1 = pe(PE1, w1, @e1, @t1, 'fc00:0:1')
    @pe2 = pe(PE2, w2, @e2, FakeTransport.new, 'fc00:0:2')
    @h1 = Datalink::Socket.new('h1', backend: :loopback, wire: w1, recv_timeout: 2).open
    @h2 = Datalink::Socket.new('h2', backend: :loopback, wire: w2, recv_timeout: 2).open
    # Each PE as bgp4rd would set it from the other's type 3 route.
    @pe1.on_worker { |sw| sw.bridge(100).flood_add(PE2, sid: 'fc00:0:2:e003::') }
    @pe2.on_worker { |sw| sw.bridge(100).flood_add(PE1, sid: 'fc00:0:1:e003::') }
  end

  def teardown
    [@pe1, @pe2].each(&:stop)
    [@h1, @h2].each(&:close)
  end

  def pe(source, wire, edge, transport, locator)
    config = Daemon::Config.new('local' => '127.0.0.1', 'srv6' => { 'source' => source },
                                'vnis' => [{ 'vni' => 100, 'ports' => ['eth2'], 'mode' => 'evpn', 'encap' => 'srv6',
                                             'sids' => { 'unicast' => "#{locator}:e002::", 'bum' => "#{locator}:e003::" } }])
    Daemon::Vtepd.new(config, ports: Vtep::Ports.loopback('eth2' => wire),
                              tunnel: Vtep::MemoryTunnel.new(source, Vtep::MemoryTunnel::Fabric.new),
                              srv6: edge, transport: transport, resolve_every: 0.05,
                              clock: -> { @now }, logger: ->(*) {}, age_every: nil).start
  end

  def recv_frame(sock, want = nil)
    loop do
      got = sock.recv.bytes
      return got if want.nil? || got == want
    end
  rescue Datalink::TimeoutError
    nil
  end

  def wait_until(seconds = 2)
    deadline = Time.now + seconds
    until (v = yield)
      flunk 'not within the deadline' if Time.now > deadline
      sleep 0.02
    end
    v
  end

  # A broadcast goes to pe2's End.DT2M SID, whole, from pe1's address,
  # and pe2 floods it to its port.
  def test_a_broadcast_crosses_to_the_end_dt2m_sid
    hello = frame('ffffffffffff', H1)
    @h1.send(hello)
    assert_equal hello, recv_frame(@h2, hello)
    assert_equal ['fc00:0:2:e003::', hello], @e1.sent.pop(timeout: 1)
    assert_equal({ rx: 1, tx: 0 }, @pe2.counters[:sids]['fc00:0:2:e003::'])
    assert_equal({ rx: 1, tx: 0 }, @pe2.counters[:peers][PE1])
    assert_equal({ rx: 0, tx: 1 }, @pe1.counters[:sids]['fc00:0:2:e003::'])
  end

  # A known remote MAC goes to the End.DT2U SID pe2 gave for it, and
  # pe2 delivers it to the port it learned h2 on.
  def test_a_unicast_crosses_to_the_end_dt2u_sid
    @h2.send(frame('ffffffffffff', H2))
    recv_frame(@h1)
    @pe1.on_worker { |sw| sw.bridge(100).macs.add(Datalink::MAC.new('02:00:00:00:01:02'), Vtep::Location.vtep(PE2, sid: 'fc00:0:2:e002::')) }
    to_h2 = frame(H2, H1, '11')
    @h1.send(to_h2)
    assert_equal to_h2, recv_frame(@h2, to_h2)
    sent = []
    sent << @e1.sent.pop(timeout: 1) until sent.last&.last == to_h2
    assert_equal 'fc00:0:2:e002::', sent.last.first
    assert_equal 1, @pe2.counters[:sids]['fc00:0:2:e002::'][:rx]
  end

  # A frame to a SID pe2 did not give out is dropped and published.
  def test_a_sid_not_ours_is_a_counted_drop
    from = @pe2.events.seq
    @e1.send(frame('ffffffffffff', H1), 'fc00:0:2:e009::')
    wait_until { @pe2.on_worker { |sw| sw.drops[:unknown_sid] } == 1 }
    drops = @pe2.events.since(from).select { |e| e[:kind].to_s == 'drop' }
    assert_equal [['unknown_sid', PE1]], drops.map { |e| [e[:data][:reason], e[:peer]] }
  end

  # show.transport has the route to each remote SID, and why one does
  # not resolve.
  def test_show_transport_has_the_route_to_each_remote_sid
    api = Daemon::Api.new(@pe1, path: '/nonexistent')
    rows = wait_until { (r = api.handle('id' => 1, 'method' => 'show.transport')[:result]).any? && r }
    assert_equal [{ encap: 'srv6', pe: PE2, sid: 'fc00:0:2:e003::', prefix: 'fc00:0:2::/48', gateway: 'fc00:12::2', dev: 'ab',
                    error: nil }], rows.map { |r| r.except(:since) }
    @t1.error = 'SID fc00:0:2:e003:: is reached only by the default route'
    wait_until { api.handle('id' => 2, 'method' => 'show.transport')[:result][0][:error] }
    assert_equal PE1, api.handle('id' => 4, 'method' => 'show.status')[:result][:srv6_source]
  end

  # A frame the kernel refuses as too big is a counted drop, too_big.
  def test_a_send_refused_for_size_is_too_big
    @e1.define_singleton_method(:send) { |*| raise Errno::EMSGSIZE }
    @h1.send(frame('ffffffffffff', H1))
    wait_until { @pe1.on_worker { |sw| sw.drops[:too_big] } == 1 }
    assert_equal 0, @pe1.counters[:sids]['fc00:0:2:e003::'][:tx], 'nothing sent'
  end
end
