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
require 'stringio'
require 'fileutils'
require 'vtep4r'
require 'vxlan/daemon/server'

# vtep4rd's start, through the seam a test uses instead of root.
class Server_Test < Test::Unit::TestCase
  include VXLAN

  def setup
    @dir = File.join(ENV['TMPDIR'] || '/tmp', "vtep4r-s#{Process.pid}-#{rand(1 << 16)}")
    FileUtils.mkdir_p(@dir)
    @file = File.join(@dir, 'vtep4rd.yml')
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  # A parent and its VLAN device in the file are refused in one line,
  # before any port is opened (docs/design/vlan-vni.md).
  def test_a_parent_and_its_vlan_device_in_the_file_are_refused_before_opening
    File.write(@file, "local: 127.0.0.36\nsocket: #{@dir}/v.sock\nvnis:\n" \
                      "  - vni: 100\n    ports: [eth2]\n  - vni: 200\n    ports: [eth2.200]\n")
    err = StringIO.new
    opened = false
    status = Daemon::Server.new(err).start(['-f', @file, '--log', File.join(@dir, 'log')], {},
                                           edges: ->(_c) { opened = true },
                                           lower: ->(n) { n == 'eth2.200' ? ['eth2'] : [] })
    assert_equal 1, status
    assert_equal "vtep4rd: port eth2 is below eth2.200: a parent and its VLAN devices are not both ports\n", err.string
    refute opened
  end
end
