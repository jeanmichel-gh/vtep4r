#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

# EVPN over MPLS: the label stack, the control word, the packet, its
# validation and its faults (bgp4r docs/design/evpn-mpls.md).
require 'vxlan/mpls/label'
require 'vxlan/mpls/control_word'
require 'vxlan/mpls/packet'
require 'vxlan/mpls/validation'
require 'vxlan/mpls/fault'
