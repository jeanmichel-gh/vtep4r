#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'vxlan/sim/config'

class Sim_config_Test < Test::Unit::TestCase
  Config = VXLAN::Sim::Config

  def test_defaults
    c = Config.new('local' => '10.255.0.11')
    assert_equal ['10.255.0.11', '127.0.0.1:8080', 4789], [c.local, c.api, c.port]
  end

  # An injector keeps no MAC table: a VTEP's keys are refused by name.
  def test_a_vteps_keys_are_refused_by_name
    e = assert_raise(Config::Error) { Config.new('local' => '1.1.1.1', 'vnis' => [], 'ageing' => 3) }
    assert_match(/vnis, ageing: an injector keeps no MAC table/, e.message)
  end

  def test_unknown_and_missing
    assert_raise(Config::Error) { Config.new('local' => '1.1.1.1', 'apx' => 1) }
    assert_raise(Config::Error) { Config.new('api' => '1') }
    assert_raise(Config::Error) { Config.new('local' => '1.1.1.1', 'port' => 'x') }
  end
end
