#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'vxlan/daemon/client'

class Client_Test < Test::Unit::TestCase
  Client = VXLAN::Daemon::Client

  def test_the_environment_wins
    assert_equal '/x/y.sock', Client.default_socket({ 'VTEP4R_SOCKET' => '/x/y.sock' })
  end

  def test_the_first_writable_place
    w = File.expand_path('../..', __dir__)
    assert_equal File.join(w, 'vtep4rd.sock'), Client.default_socket({}, ['/proc/nope/vtep4r', w])
  end

  def test_none_writable_still_names_run
    assert_equal '/run/vtep4r/vtep4rd.sock', Client.default_socket({}, ['/proc/nope/vtep4r'])
  end

  def test_the_order
    c = Client.candidates({ 'XDG_RUNTIME_DIR' => '/run/user/1000', 'TMPDIR' => '/proc/missing' })
    assert_equal ['/run/vtep4r', '/run/user/1000/vtep4r', '/tmp/vtep4r'], c
  end

  def test_no_daemon_is_said_plainly
    e = assert_raise(Client::Error) { Client.new('/proc/nope/vtep4rd.sock').call('api.info') }
    assert_match(%r{no vtep4rd answers on /proc/nope/vtep4rd.sock}, e.message)
  end
end
