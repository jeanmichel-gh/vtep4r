#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# Runs every unit test under test/unit, at any depth. The same command
# works on a laptop, in Docker and in CI:
#
#   ruby test/run_unit.rb
#
# It sets the load path and working directory itself, so no -I. is
# needed. datalink-socket comes from the gem, or from DATALINK_LIB, a
# checkout's lib/ directory, when it is not installed.

root = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(root) unless $LOAD_PATH.include?(root)
$LOAD_PATH.unshift(ENV['DATALINK_LIB']) if ENV['DATALINK_LIB']
Dir.chdir(root)

require 'test/unit'
Dir['test/unit/**/*_test.rb'].sort.each { |f| require "./#{f}" }
