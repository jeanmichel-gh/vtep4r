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

require 'socket'
require 'ipaddr'

module VXLAN
  module Vtep
    # The SRv6 edge (bgp4r docs/design/evpn-srv6.md, decisions 2 and 3):
    # Ethernet frames in IPv6, Next Header 143 (RFC 8986 section 10.1),
    # with one segment and so no SRH (section 5.3: "The push of the SRH MAY
    # be omitted when the SRv6 Policy only contains one segment").
    #
    #   send(octets, sid)  the frame to a remote PE's SID; the kernel's
    #                      route to the SID's locator picks the way
    #   recv(timeout)      [source, our SID it came to, the frame], or nil
    #
    # The kernel has no End.DT2U or End.DT2M (measured on Linux 7.0), so it
    # does not decapsulate these: bgp4rd puts each of our SIDs in the local
    # table, `ip -6 route replace local SID/128 dev lo`, the kernel delivers
    # the packet up, and this one raw socket reads it. IPV6_RECVPKTINFO
    # says which SID it came to. A raw IPv6 socket answers the payload
    # alone, the frame (RFC 3542 section 3).
    #
    # The socket is not bound: a raw socket bound to an address reads only
    # packets to that address, and ours go to the SIDs. The source is set
    # per packet with IPV6_PKTINFO instead.
    #
    # IPV6_MTU_DISCOVER is IPV6_PMTUDISC_DO, so a frame too large for the
    # way out is refused with EMSGSIZE and not fragmented (decision 3;
    # measured: the default and IPV6_DONTFRAG both fragmented). vtep4rd
    # counts that as the drop too_big.
    class Srv6Socket
      ETHERNET = 143   # RFC 8986 section 10.1
      # linux/in6.h; Ruby's Socket has neither name.
      IPV6_MTU_DISCOVER = 23
      IPV6_PMTUDISC_DO = 2

      attr_reader :source

      def initialize(source)
        @source = Srv6Socket.address(source, 'the srv6 source')
        @sock = Socket.new(Socket::AF_INET6, Socket::SOCK_RAW, ETHERNET)
        @sock.setsockopt(Socket::IPPROTO_IPV6, Socket::IPV6_RECVPKTINFO, 1)
        @sock.setsockopt(Socket::IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)
        @from = Socket::AncillaryData.ipv6_pktinfo(Addrinfo.ip(@source), 0)
      end

      def send(octets, sid)
        @sock.sendmsg(octets, 0, Addrinfo.ip(sid), @from)
      end

      def recv(timeout)
        return nil unless IO.select([@sock], nil, nil, timeout)

        data, from, _flags, *controls = @sock.recvmsg(65_535, 0, nil)
        info = controls.find { |c| c.level == Socket::IPPROTO_IPV6 && c.type == Socket::IPV6_PKTINFO }
        return nil unless info

        [from.ip_address, IPAddr.new(info.ipv6_pktinfo_addr.ip_address).to_s, data.b]
      end

      def close
        @sock.close unless @sock.closed?
      end

      # An IPv6 address in its canonical text.
      def self.address(value, what)
        a = IPAddr.new(value.to_s)
        raise ArgumentError, "#{what} #{value} is not an IPv6 address" unless a.ipv6?

        a.to_s
      rescue IPAddr::Error
        raise ArgumentError, "#{what} #{value.inspect} is not an IPv6 address"
      end
    end

    # The same in memory, for tests. Each edge on a Fabric owns a locator,
    # an IPv6 prefix, and a frame sent to a SID goes to the edge whose
    # locator holds it, as the kernel's routes would take it. A SID no
    # locator holds goes nowhere, as one with no route.
    class MemorySrv6
      class Fabric
        def initialize
          @edges = []
          @lock = Mutex.new
        end

        def attach(locator, queue)
          @lock.synchronize { @edges << [IPAddr.new(locator), queue] }
        end

        def deliver(from, sid, octets)
          a = IPAddr.new(sid)
          q = @lock.synchronize { @edges.find { |p, _| p.include?(a) }&.last }
          q&.push([from, a.to_s, octets.b])
          !q.nil?
        end
      end

      attr_reader :source, :sent

      def initialize(source, locator, fabric)
        @source = Srv6Socket.address(source, 'the srv6 source')
        @fabric = fabric
        @queue = Queue.new
        @sent = Queue.new
        fabric.attach(locator, @queue)
      end

      def send(octets, sid)
        @sent.push([sid, octets.b])
        @fabric.deliver(@source, sid, octets)
      end

      def recv(timeout)
        @queue.pop(timeout: timeout)
      end

      def close; end
    end
  end
end
