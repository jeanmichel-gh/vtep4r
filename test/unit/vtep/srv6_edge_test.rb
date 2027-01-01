#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'vxlan/vtep/srv6_edge'

# The SRv6 edge's in-memory twin, and what both check. Srv6Socket itself
# needs root and a kernel: test/lab/srv6_test.rb runs it.
class Srv6_edge_Test < Test::Unit::TestCase
  include VXLAN::Vtep

  # A frame goes to the edge whose locator holds the SID, as the kernel's
  # route to the locator would take it, with the sender's address and
  # the SID it came to.
  def test_a_frame_reaches_the_edge_whose_locator_holds_the_sid
    fabric = MemorySrv6::Fabric.new
    a = MemorySrv6.new('fc00:0:1::1', 'fc00:0:1::/48', fabric)
    b = MemorySrv6.new('FC00:0:2::1', 'fc00:0:2::/48', fabric)
    assert_equal 'fc00:0:2::1', b.source
    assert a.send('frame', 'FC00:0:2:E002::')
    assert_equal ['fc00:0:1::1', 'fc00:0:2:e002::', 'frame'], b.recv(1)
    assert_nil a.recv(0.05)
    assert_equal ['FC00:0:2:E002::', 'frame'], a.sent.pop
  end

  def test_a_sid_no_locator_holds_goes_nowhere
    a = MemorySrv6.new('fc00:0:1::1', 'fc00:0:1::/48', MemorySrv6::Fabric.new)
    refute a.send('frame', 'fc00:0:9:e002::')
  end

  def test_the_source_is_an_ipv6_address
    assert_raise_message(/the srv6 source 10.0.0.1 is not an IPv6 address/) { Srv6Socket.address('10.0.0.1', 'the srv6 source') }
    assert_raise_message(/is not an IPv6 address/) { Srv6Socket.address('nonsense', 'the srv6 source') }
    assert_equal 'fc00:0:1::1', Srv6Socket.address('fc00:0:1:0:0::1', 'x')
  end
end
