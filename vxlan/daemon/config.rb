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

require 'yaml'
require 'ipaddr'

module VXLAN
  module Daemon
    # vtep4rd's file, read and checked. Unknown keys are refused by name,
    # as bgp4rd refuses them, so a typo is an error and not a default.
    #
    #   local: 10.255.0.11
    #   socket: /run/vtep4r/vtep4rd.sock
    #   receive_policy: rfc
    #   ageing: 300
    #   mtu: 1500
    #   core: [eth1]             # EVPN over MPLS: the devices toward the core
    #   srv6:                    # EVPN over SRv6: the PE's IPv6 address,
    #     source: fc00:0:1::1    # the source of what it sends
    #   vnis:
    #     - vni: 100
    #       ports: [eth2]
    #       mode: learn            # or evpn
    #       flood: [10.255.0.12]   # static, for learn mode
    #     - vni: 200               # EVPN over MPLS: the bridge domain's number
    #       ports: [eth3]
    #       mode: evpn
    #       encap: mpls            # vxlan, the default, or mpls
    #       labels: { unicast: 25000, bum: 25001 }   # or set later by vni.labels
    #     - vni: 300               # EVPN over SRv6
    #       ports: [eth4]
    #       mode: evpn
    #       encap: srv6
    #       sids: { unicast: 'fc00:0:1:e002::', bum: 'fc00:0:1:e003::' }   # or set later by vni.sids
    class Config
      class Error < StandardError; end

      TOP = %w[local socket receive_policy ageing mtu core srv6 vnis].freeze
      VNI = %w[vni ports mode flood ageing encap labels sids].freeze
      LABELS = %w[unicast bum].freeze
      SRV6 = %w[source].freeze

      # srv6_source is nil when there is no srv6: block.
      attr_reader :local, :socket, :receive_policy, :ageing, :mtu, :vnis, :core, :srv6_source

      def self.load(path)
        new(YAML.safe_load(File.read(path), filename: path) || {})
      rescue Psych::SyntaxError => e
        raise Error, e.message
      end

      def initialize(hash)
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        refuse(h.keys - TOP, 'key')
        @local = h['local'] or raise Error, 'local: the VTEP address is required'
        @socket = h['socket']
        @receive_policy = (h['receive_policy'] || 'rfc').to_sym
        @ageing = Integer(h['ageing'] || 300)
        @mtu = Integer(h['mtu'] || 1500)
        @core = Array(h['core']).map(&:to_s)
        @srv6_source = srv6(h['srv6'])
        @vnis = Array(h['vnis']).map { |v| vni(v) }
      rescue ArgumentError, TypeError => e
        raise Error, e.message
      end

      # What Vtep::Switch.new takes.
      def switch_args
        { local: @local, mtu: @mtu, policy: @receive_policy, vnis: @vnis }
      end

      # Every host port, across the VNIs.
      def ports
        @vnis.flat_map { |v| v[:ports] }
      end

      private

      def vni(v)
        raise Error, "a vnis entry is not a mapping: #{v.inspect}" unless v.is_a?(Hash)

        v = v.transform_keys(&:to_s)
        refuse(v.keys - VNI, 'vnis key')
        # In evpn mode bgp4rd keeps the flood list through the API, in the
        # one list the file's VTEPs would share (bgp4r docs/design/evpn.md).
        if v['mode'].to_s == 'evpn' && !Array(v['flood']).empty?
          raise Error, "vni #{v['vni']}: flood is for learn mode; in evpn mode bgp4rd sets the flood list"
        end
        { vni: Integer(v['vni'] || raise(Error, 'vnis: an entry has no vni')),
          ports: Array(v['ports']).map(&:to_s), mode: (v['mode'] || 'learn').to_sym,
          flood: Array(v['flood']).map(&:to_s), ageing: Integer(v['ageing'] || @ageing),
          encap: (v['encap'] || 'vxlan').to_sym, labels: labels(v), sids: sids(v) }
      end

      # { unicast:, bum: }, both or neither, or nil: two SIDs, as text.
      def sids(v)
        l = v['sids'] or return nil
        raise Error, "vni #{v['vni']}: sids is a mapping of unicast and bum" unless l.is_a?(Hash)

        l = l.transform_keys(&:to_s)
        refuse(l.keys - LABELS, 'sids key')
        raise Error, "vni #{v['vni']}: sids needs both unicast and bum" unless (LABELS - l.keys).empty?

        { unicast: l['unicast'].to_s, bum: l['bum'].to_s }
      end

      def srv6(s)
        return nil if s.nil?
        raise Error, 'srv6 is a mapping with source' unless s.is_a?(Hash)

        s = s.transform_keys(&:to_s)
        refuse(s.keys - SRV6, 'srv6 key')
        src = s['source'] or raise Error, 'srv6: source, the PE\'s IPv6 address, is required'
        a = IPAddr.new(src.to_s)
        raise Error, "srv6: source #{src} is not an IPv6 address" unless a.ipv6?

        a.to_s
      rescue IPAddr::Error
        raise Error, "srv6: source #{src.inspect} is not an IPv6 address"
      end

      # { unicast:, bum: }, both or neither, or nil.
      def labels(v)
        l = v['labels'] or return nil
        raise Error, "vni #{v['vni']}: labels is a mapping of unicast and bum" unless l.is_a?(Hash)

        l = l.transform_keys(&:to_s)
        refuse(l.keys - LABELS, 'labels key')
        raise Error, "vni #{v['vni']}: labels needs both unicast and bum" unless (LABELS - l.keys).empty?

        { unicast: Integer(l['unicast']), bum: Integer(l['bum']) }
      end

      def refuse(keys, what)
        raise Error, "unknown #{what} #{keys.join(', ')}" unless keys.empty?
      end
    end
  end
end
