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
require 'tmpdir'
require 'fileutils'
require 'vxlan/vtep/stack'

# Which device sits on which, read from a /sys/class/net laid out in a
# temporary directory as the kernel lays it out: a VLAN device has a
# lower_PARENT entry (measured on Linux 7.0, docs/design/vlan-vni.md).
class Stack_Test < Test::Unit::TestCase
  include VXLAN::Vtep

  def setup
    @root = Dir.mktmpdir('vtep4r-sys')
    { 'eth2' => nil, 'eth3' => nil, 'eth2.100' => 'eth2', 'eth2.200' => 'eth2',
      'eth2.1000' => 'eth2', 'eth2.1000.10' => 'eth2.1000' }.each do |dev, lower|
      FileUtils.mkdir_p(File.join(@root, dev))
      File.symlink("../#{lower}", File.join(@root, dev, "lower_#{lower}")) if lower
      File.symlink("../#{dev}", File.join(@root, lower, "upper_#{dev}")) if lower
    end
  end

  def teardown
    FileUtils.rm_rf(@root)
  end

  def lower
    Stack.sysfs(@root)
  end

  def test_a_vlan_device_is_on_its_parent
    assert_equal ['eth2'], lower.call('eth2.100')
    assert_equal [], lower.call('eth2')
  end

  def test_an_unknown_device_has_nothing_below
    assert_equal [], lower.call('nosuch0')
  end

  def test_below_is_every_device_under_one
    assert_equal %w[eth2.1000 eth2], Stack.below('eth2.1000.10', lower)
  end

  def test_a_parent_with_its_vlan_device_conflicts
    assert_equal %w[eth2 eth2.100], Stack.conflict(%w[eth2 eth2.100], lower)
    assert_equal %w[eth2 eth2.100], Stack.conflict(%w[eth2.100 eth2], lower)
  end

  # A QinQ C-VLAN device is two levels above the trunk.
  def test_qinq_conflicts_at_every_level
    assert_equal %w[eth2.1000 eth2.1000.10], Stack.conflict(%w[eth2.1000 eth2.1000.10], lower)
    assert_equal %w[eth2 eth2.1000.10], Stack.conflict(%w[eth2 eth2.1000.10], lower)
  end

  def test_siblings_and_other_devices_do_not_conflict
    assert_nil Stack.conflict(%w[eth2.100 eth2.200 eth2.1000.10 eth3], lower)
  end

  def test_none_sees_no_stack
    assert_nil Stack.conflict(%w[eth2 eth2.100], Stack::NONE)
  end
end
