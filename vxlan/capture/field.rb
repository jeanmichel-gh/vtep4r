#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

module VXLAN
  # A packet's fields for a capture, in the shape routescope's packet
  # pane reads, and bfd4r, datalink-socket, ospfv2 and isis print
  # (routescope docs/design/vtep-capture.md):
  #
  #   { name:, offset:, length:, value:, show:, mask:, children: }
  #
  # offset and length are in octets from the start of the frame. value is
  # what the wire holds: an Integer, or the octets as hex. mask marks the
  # bits of a field that shares its octets with others, as the flags of a
  # VXLAN header or a label stack entry's label, TC, S and TTL. show is
  # the text for a person. Keys with no value are left out.
  #
  # Plain Ruby on octets: no socket, no privilege. The classes' to_capture
  # methods and vtep4r capture (vxlan/capture.rb) use it.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, mask: nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:mask] = mask if mask
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets) = octets.unpack1('H*')

    # The customer's frame inside a VTEP's packet, from its first octet,
    # placed at +offset+ in the capture: one "Inner frame" field holding
    # datalink-socket's reading of it, with Capture.ethernet's answer.
    # datalink-socket's capture code is loaded only when a capture runs.
    #
    #   { field:, summary:, errors: [] }
    def inner(octets, offset)
      require 'datalink/capture/ethernet'
      r = Datalink::Capture.ethernet(octets, offset)
      summary = r[:resolution] ? "#{r[:summary]}: #{r[:resolution]}" : r[:summary]
      { field: field('Inner frame', offset, octets.bytesize, nil, summary, children: r[:fields]),
        summary: summary, errors: r[:errors] }
    end
  end
end
