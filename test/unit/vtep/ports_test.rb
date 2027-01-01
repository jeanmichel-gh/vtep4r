#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'vxlan/vtep/ports'

class Ports_Test < Test::Unit::TestCase
  require 'datalink/backends/loopback'
  Loopback = Datalink::Backends::Loopback

  def test_a_loopback_port_sends_and_receives
    w = Loopback::Wire.new
    ports = VXLAN::Vtep::Ports.loopback('eth2' => w)
    host = Datalink::Socket.new('h1', backend: :loopback, wire: w, recv_timeout: 1).open
    frame = ['ffffffffffff020000000101' + '88b5' + '00' * 46].pack('H*')
    host.send(frame)
    assert_equal frame, ports.recv('eth2', 1)
    ports.send('eth2', frame)
    assert_equal frame, host.recv.bytes
    assert_nil ports.recv('eth2', 0.01)
    assert_equal ['eth2'], ports.names
  ensure
    ports&.close
    host&.close
  end

  def test_a_port_opens_and_closes_at_run_time
    require 'datalink/backends/loopback'
    w = Loopback::Wire.new
    ports = VXLAN::Vtep::Ports.loopback({ 'eth2' => Loopback::Wire.new, 'eth3' => w }, ['eth2'])
    refute ports.open?('eth3')
    assert ports.open('eth3')
    refute ports.open('eth3')
    assert_equal %w[eth2 eth3], ports.names
    assert ports.close_port('eth3')
    refute ports.close_port('eth3')
    assert_raise(IOError) { ports.send('eth3', 'x'.b) }
  ensure
    ports&.close
  end

  def test_a_port_with_no_opener
    assert_raise(ArgumentError) { VXLAN::Vtep::Ports.new.open('eth2') }
  end
end
