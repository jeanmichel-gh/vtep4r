#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of VTEP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

module VXLAN
  module Vtep
    # Where a MAC is: on a host port, or behind a remote VTEP. Over MPLS
    # a remote MAC also has the label its PE gave (RFC 7432 section 9.2.1,
    # Label1 of its type 2 route); over SRv6 the SID its PE gave, End.DT2U
    # from the L2 Service TLV of that route (RFC 9252 section 6.2).
    Location = Struct.new(:kind, :name, :label, :sid) do
      def self.port(name)
        new(:port, name)
      end

      def self.vtep(address, label = nil, sid: nil)
        new(:vtep, address, label, sid)
      end

      def port?
        kind == :port
      end

      def vtep?
        kind == :vtep
      end

      def to_s
        return "#{kind} #{name} sid #{sid}" if sid

        label ? "#{kind} #{name} label #{label}" : "#{kind} #{name}"
      end
    end

    # What the Forwarder answers. Deliver and Tunnel are for the edges to
    # carry out; Learn, Note and Drop are for Switch.
    #
    #   Deliver  a frame's octets out of a host port
    #   Tunnel   a Packet to a VTEP, from a UDP source port
    #   Push     an Mpls::Packet (the remote PE's label, the control word
    #            and the frame) to a PE, for the MPLS edge to put its
    #            transport labels on
    #   EncapsL2 a frame to a remote PE's SID, for the SRv6 edge to put an
    #            IPv6 header on (RFC 8986 section 5.3, H.Encaps.L2,
    #            with one segment and so no SRH)
    #   Learn    a MAC seen at a location, in a VNI
    #   Note     a finding the receiver ignores, by name
    #   Drop     why a frame or packet went nowhere
    Deliver = Struct.new(:port, :octets)
    Tunnel = Struct.new(:vtep, :packet, :source_port)
    Push = Struct.new(:vtep, :label, :packet)
    EncapsL2 = Struct.new(:vtep, :sid, :octets)
    Learn = Struct.new(:vni, :mac, :location)
    Note = Struct.new(:finding)
    Drop = Struct.new(:reason)

    # A change in a MAC table, for bgp4rd's type 2 routes and routescope:
    # :learned, :moved or :aged. +location+ is where the MAC is, or was
    # for :aged; +from+ is where a :moved MAC was before.
    Event = Struct.new(:type, :vni, :mac, :location, :from)
  end
end
