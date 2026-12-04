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

require 'vxlan/logging'
require 'vxlan/vtep'
require 'vxlan/vtep/ports'
require 'vxlan/vtep/tunnel'
require 'vxlan/vtep/transport'
require 'vxlan/vtep/srv6_edge'
require 'vxlan/mpls'
require 'vxlan/daemon/config'
require 'vxlan/daemon/events'

module VXLAN
  module Daemon
    # vtep4rd's running part: the edges wired to a Vtep::Switch.
    #
    # **One worker thread owns the Switch.** Each port has a reader thread,
    # the tunnel has one, and the ager ticks; all of them only push work
    # on a queue, so a reader never blocks on forwarding (CLAUDE.md, "the
    # thread that reads a port must not block") and the Switch needs no
    # lock. Anything else that reads or changes the state, such as the
    # control API, runs its block on that thread through #on_worker.
    #
    # What happens is published on #events: MACs learned, moved and aged,
    # drops, and configuration changes.
    #
    # The clock is a callable answering seconds, so a test can move time.
    class Vtepd
      include VXLAN::Logging

      POLL = 0.2   # seconds a reader waits before checking it should stop

      # Keys of the file a reload cannot apply to a running vtep4rd.
      RESTART_KEYS = %i[local mtu receive_policy socket core srv6_source].freeze

      attr_reader :config, :switch, :counters, :events

      # The MPLS edge (bgp4r docs/design/evpn-mpls.md): +core+ is a Ports
      # of the core devices, read for EtherType 0x8847; +transport+ a
      # Vtep::Transport, which resolves each remote PE every
      # +resolve_every+ seconds and when a PE is first needed. Without
      # them, a frame for a PE is a drop, no_mpls_edge.
      #
      # The SRv6 edge (bgp4r docs/design/evpn-srv6.md): +srv6+ is a
      # Vtep::Srv6Socket, or a MemorySrv6 in a test. Without it, a frame
      # for a PE's SID is a drop, no_srv6_edge. With a +transport+ too, the
      # resolver reads the kernel's route to each remote SID for
      # show.transport; the send does not wait on it, since the kernel
      # routes each packet.
      #
      # +lower+ says which device is below which (Vtep::Stack), so a
      # parent and its VLAN devices are never both ports, at start or on
      # vni.add and reload.
      def initialize(config, ports:, tunnel:, clock: nil, logger: nil, age_every: 1.0, events: nil,
                     core: nil, transport: nil, resolve_every: 1.0, lower: Vtep::Stack::NONE, srv6: nil)
        @config = config
        @switch = Vtep::Switch.new(**config.switch_args, lower: lower)
        @ports = ports
        @tunnel = tunnel
        @core = core
        @transport = transport
        @resolve_every = resolve_every
        @srv6 = srv6
        @hops = {}      # remote PE => [Transport::Hop, since], on the worker
        @sid_routes = {} # remote SID => [Transport::SidRoute, since], on the worker
        @resolve = Queue.new
        @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        self.logger = logger if logger
        @age_every = age_every
        @events = events || Events.new
        @queue = Queue.new
        @threads = []
        @readers = {}
        @counters = { ports: Hash.new { |h, k| h[k] = { rx: 0, tx: 0 } },
                      peers: Hash.new { |h, k| h[k] = { rx: 0, tx: 0 } },
                      core: Hash.new { |h, k| h[k] = { rx: 0, tx: 0 } },
                      sids: Hash.new { |h, k| h[k] = { rx: 0, tx: 0 } } }
      end

      def start
        @running = true
        @threads << Thread.new { work }
        @ports.names.each { |n| start_reader(n) }
        @threads << Thread.new { read_tunnel }
        @threads << Thread.new { tick } if @age_every
        @core&.names&.each { |n| start_core_reader(n) }
        @threads << Thread.new { read_srv6 } if @srv6
        @threads << Thread.new { resolver } if @transport
        log(:info, "vtep4rd #{@config.local}: vnis #{@switch.bridges.map(&:vni).join(', ')}, " \
                   "ports #{@ports.names.join(', ')}#{", core #{@core.names.join(', ')}" if @core}" \
                   "#{", srv6 from #{@srv6.source}" if @srv6}")
        self
      end

      def stop
        @running = false
        @queue.push([:stop])
        @resolve.push(:stop)
        (@threads + @readers.values).each { |t| t.join(2) || t.kill }
        @threads.clear
        @readers.clear
        @ports.close
        @core&.close
        @srv6&.close
        @tunnel.close
        self
      end

      # Runs the block on the worker thread with the Switch, and answers
      # its value. Raises what the block raised.
      def on_worker(&block)
        reply = Queue.new
        @queue.push([:call, block, reply])
        ok, value = reply.pop
        ok ? value : raise(value)
      end

      # A reload's report in words: "changed 100; needs_restart local", or
      # "nothing changed". Plain text, not a Hash's inspect, whose form
      # differs between Ruby versions.
      def self.describe(report)
        parts = report.reject { |_, l| l.empty? }.map { |k, l| "#{k} #{l.join(', ')}" }
        parts.empty? ? 'nothing changed' : parts.join('; ')
      end

      # The host ports open now, sorted.
      def port_names
        @ports.names.sort
      end

      # The SRv6 edge's source address, or nil without one.
      def srv6_source
        @srv6&.source
      end

      # The core devices read now, sorted.
      def core_names
        @core ? @core.names.sort : []
      end

      # Each remote PE's transport, for show.transport, and over SRv6 the
      # route to each remote SID. Call on the worker.
      def transport_rows
        @hops.sort.map { |_, (hop, since)| { encap: 'mpls' }.merge(hop.to_h, since: since) } +
          @sid_routes.sort.map { |_, (route, since)| { encap: 'srv6' }.merge(route.to_h, since: since) }
      end

      # Every remote PE now, resolved again on the resolver's thread.
      def resolve_now
        @resolve.push(:all)
      end

      # Age the MAC tables now, on the worker thread.
      def age_now
        on_worker { |sw| sw.age(@clock.call) && nil }
      end

      # A VNI added at run time: its bridge domain, and its ports opened.
      # +args+ as a vnis entry of the file.
      def add_vni(**args)
        on_worker do |sw|
          bd = sw.add_vni(**args)
          bd.ports.each { |p| start_reader(p) if @ports.open(p) }
          config_event("vni #{bd.vni} added, ports #{bd.ports.join(', ')}", vni: bd.vni)
          bd
        end
      end

      # A VNI removed: its bridge domain, its MAC table, its ports closed.
      def del_vni(vni)
        on_worker do |sw|
          bd = sw.del_vni(vni) or raise ArgumentError, "no vni #{vni}"
          bd.ports.each { |p| @ports.close_port(p) }
          config_event("vni #{vni} removed", vni: vni)
          bd
        end
      end

      # The file again, as SIGHUP and config.reload: VNIs added, removed
      # or replaced (when their ports or mode changed, which loses their
      # MACs), and a learn-mode VNI's flood list and any VNI's ageing set
      # in place. A key in RESTART_KEYS that changed is reported, not
      # applied.
      def reload(new_config)
        restart = RESTART_KEYS.reject { |k| new_config.public_send(k) == @config.public_send(k) }
        report = { added: [], removed: [], replaced: [], changed: [], needs_restart: restart }
        old = @config.vnis.to_h { |v| [v[:vni], v] }
        new = new_config.vnis.to_h { |v| [v[:vni], v] }
        (old.keys - new.keys).each { |vni| del_vni(vni) && report[:removed] << vni }
        new.each do |vni, v|
          was = old[vni]
          if was.nil?
            add_vni(**v) && report[:added] << vni
          elsif was[:ports] != v[:ports] || was[:mode] != v[:mode] || was[:encap] != v[:encap]
            del_vni(vni)
            add_vni(**v)
            report[:replaced] << vni
          elsif in_place(vni, v)
            report[:changed] << vni
          end
        end
        @config = new_config
        on_worker { config_event("reloaded: #{Vtepd.describe(report)}", report: report) }
        report
      end

      private

      def in_place(vni, v)
        on_worker do |sw|
          bd = sw.bridge(vni)
          ageing = bd.macs.ageing != v[:ageing] && (bd.macs.ageing = v[:ageing])
          flood = bd.learn_remote? && bd.flood_replace(v[:flood])
          # Labels and SIDs in the file are set in place; a file with none
          # leaves what vni.labels or vni.sids set.
          labels = v[:labels] && sw.set_labels(vni, **v[:labels])
          sids = v[:sids] && sw.set_sids(vni, **v[:sids])
          ageing || flood || labels || sids
        end
      end

      def start_reader(name)
        @readers[name] = Thread.new { read_port(name) }
      end

      # A port closed under its reader (vni.del) ends the loop: Linux
      # raises IOError, the loopback backend Datalink::Error. Only an error
      # on a port that should still be open is logged.
      #
      # An interface that goes down answers ENETDOWN once to a packet
      # socket, and the socket works again when it comes back up. So a
      # system error on an open port is logged once, and the reader waits
      # and reads again.
      def read_port(name)
        failing = false
        while @running && @ports.open?(name)
          begin
            octets = @ports.recv(name, POLL)
            failing = false
            @queue.push([:port, name, octets]) if octets
          rescue SystemCallError => e
            raise unless @running && @ports.open?(name)

            log(:warn, "port #{name}: #{e.message}; reading again") unless failing
            failing = true
            sleep POLL
          end
        end
      rescue IOError, SystemCallError, Datalink::Error => e
        log(:error, "port #{name}: #{e.message}") if @running && @ports.open?(name)
      end

      def start_core_reader(name)
        @readers["core #{name}"] = Thread.new { read_core(name) }
      end

      # As read_port, for a core device.
      def read_core(name)
        failing = false
        while @running && @core.open?(name)
          begin
            octets = @core.recv(name, POLL)
            failing = false
            @queue.push([:core, name, octets]) if octets
          rescue SystemCallError => e
            raise unless @running && @core.open?(name)

            log(:warn, "core #{name}: #{e.message}; reading again") unless failing
            failing = true
            sleep POLL
          end
        end
      rescue IOError, SystemCallError, Datalink::Error => e
        log(:error, "core #{name}: #{e.message}") if @running && @core.open?(name)
      end

      # Resolves the remote PEs off the worker, since `ip` takes time: all
      # of them every resolve_every seconds, and one PE at once when a
      # frame first needs it. The worker applies what it found. Each round
      # also reads the route to every remote SID.
      #
      # An error is logged and the next round tried, as the worker does:
      # a resolver that stopped would leave every PE unreached for good.
      def resolver
        while @running
          job = @resolve.pop(timeout: @resolve_every)
          break if job == :stop || !@running

          begin
            all = job.nil? || job == :all
            pes, sids = all ? on_worker { |sw| [mpls_pes(sw), srv6_sids(sw)] } : [[job], []]
            hops = pes.uniq.map { |pe| @transport.resolve(pe) }
            @queue.push([:hops, hops, all])
            @queue.push([:sid_routes, sids.map { |pe, sid| @transport.resolve_sid(pe, sid) }]) if all
          rescue StandardError => e
            log(:error, "resolver: #{e.class}: #{e.message}") if @running
          end
        end
      end

      # The PEs the MPLS VNIs send to: their flood lists and their remote
      # MACs.
      def mpls_pes(sw)
        sw.bridges.select(&:mpls?).flat_map do |bd|
          bd.flood + bd.macs.rows(now: 0).filter_map { |r| r[:vtep] }
        end.uniq
      end

      # The SIDs the SRv6 VNIs send to, as [pe, sid]: their flood lists'
      # and their remote MACs'.
      def srv6_sids(sw)
        sw.bridges.select(&:srv6?).flat_map do |bd|
          bd.flood.map { |v| [v, bd.flood_sid(v)] } +
            bd.macs.rows(now: 0).filter_map { |r| [r[:vtep], r[:sid]] if r[:sid] }
        end.uniq
      end

      # The routes to the remote SIDs, all of them each round. One whose
      # route changed is logged; one no longer used is forgotten.
      def apply_sid_routes(routes)
        now = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ')
        routes.each do |r|
          old, = @sid_routes[r.sid]
          next if old && old.to_h == r.to_h

          @sid_routes[r.sid] = [r, now]
          log(r.ok? ? :info : :warn, "transport #{r.pe} sid #{r.sid}: " +
                                     (r.ok? ? "#{r.prefix} via #{r.gateway || 'connected'} #{r.dev}" : r.error))
        end
        (@sid_routes.keys - routes.map(&:sid)).each { |sid| @sid_routes.delete(sid) }
      end

      # A resolution applied. A PE whose hop changed is logged; with all,
      # a PE no longer used is forgotten.
      def apply_hops(hops, all)
        now = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ')
        hops.each do |hop|
          old, = @hops[hop.pe]
          next if old && old.to_h == hop.to_h

          @hops[hop.pe] = [hop, now]
          log(hop.ok? ? :info : :warn, "transport #{hop.pe}: " +
                                       (hop.ok? ? "labels #{hop.labels.join('/')} via #{hop.gateway} #{hop.dev}" : hop.error))
        end
        return unless all

        (@hops.keys - hops.map(&:pe)).each { |pe| @hops.delete(pe) }
      end

      # A frame from a core device: past its Ethernet header, if it is
      # MPLS unicast, to the Switch.
      def from_core(dev, octets)
        return unless octets.bytesize > 14 && octets.byteslice(12, 2).unpack1('n') == Vtep::Ports::MPLS

        @counters[:core][dev][:rx] += 1
        execute(@switch.from_core(octets.byteslice(14..), @clock.call), port: nil, core: dev)
      end

      # A Push carried out: the PE's hop, its transport labels above the
      # packet, out of the hop's device. RFC 3032 section 5: EtherType
      # 0x8847. A PE not resolved yet is asked for and this frame dropped.
      def push(a)
        hop, = @hops[a.vtep]
        unless hop&.ok?
          @resolve.push(a.vtep) unless hop
          return drop(:no_transport, peer: a.vtep, detail: hop&.error)
        end

        payload = hop.labels.map { |l| Mpls::Label.new(label: l).encode }.join + a.packet.encode
        return drop(:too_big, peer: a.vtep) if payload.bytesize > hop.mtu

        frame = mac(hop.mac) + mac(hop.src_mac) + [Vtep::Ports::MPLS].pack('n') + payload
        @core.open(hop.dev) && start_core_reader(hop.dev)
        @core.send(hop.dev, frame)
        @counters[:core][hop.dev][:tx] += 1
        @counters[:peers][a.vtep][:tx] += 1
      end

      # An EncapsL2 carried out: the frame to the remote PE's SID. The
      # kernel puts the IPv6 header on and routes it.
      def encaps(a)
        @srv6.send(a.octets, a.sid)
        @counters[:sids][a.sid][:tx] += 1
        @counters[:peers][a.vtep][:tx] += 1
      end

      # A frame that came over SRv6: counted against the SID it came to,
      # then to the Switch.
      def from_srv6(src, sid, octets)
        @counters[:sids][sid][:rx] += 1
        @counters[:peers][src][:rx] += 1
        execute(@switch.from_srv6(sid, octets, @clock.call), peer: src)
      end

      def read_srv6
        while @running
          got = @srv6.recv(POLL)
          @queue.push([:srv6, *got]) if got
        end
      rescue IOError, SystemCallError => e
        log(:error, "srv6: #{e.message}") if @running
      end

      def mac(text)
        [text.delete(':')].pack('H*')
      end

      def drop(reason, peer: nil, port: nil, detail: nil)
        @switch.drops[reason] += 1
        @events.publish(:drop, "drop #{reason}#{peer ? " to #{peer}" : ''}#{detail ? ": #{detail}" : ''}",
                        peer: peer, data: { reason: reason.to_s, port: port }.compact)
      end

      def read_tunnel
        while @running
          from, octets = @tunnel.recv(POLL)
          @queue.push([:tunnel, from, octets]) if from
        end
      rescue IOError, SystemCallError => e
        log(:error, "tunnel: #{e.message}") if @running
      end

      def tick
        while @running
          sleep @age_every
          @queue.push([:age])
        end
      end

      def work
        loop do
          job = @queue.pop
          case job[0]
          when :stop then break
          when :port
            @counters[:ports][job[1]][:rx] += 1
            execute(@switch.from_port(job[1], job[2], @clock.call), port: job[1])
          when :tunnel
            @counters[:peers][job[1]][:rx] += 1
            execute(@switch.from_tunnel(job[1], job[2], @clock.call), peer: job[1])
          when :core then from_core(job[1], job[2])
          when :srv6 then from_srv6(job[1], job[2], job[3])
          when :hops then apply_hops(job[1], job[2])
          when :sid_routes then apply_sid_routes(job[1])
          when :age then @switch.age(@clock.call)
          when :call then call(job[1], job[2])
          end
          report_events
        end
      end

      def call(block, reply)
        reply.push([true, block.call(@switch)])
      rescue StandardError => e
        reply.push([false, e])
      end

      def execute(actions, port: nil, peer: nil, core: nil)
        actions.each do |a|
          case a
          when Vtep::Deliver
            @ports.send(a.port, a.octets)
            @counters[:ports][a.port][:tx] += 1
          when Vtep::Tunnel
            @tunnel.send(a.packet.encode, a.vtep, a.source_port)
            @counters[:peers][a.vtep][:tx] += 1
          when Vtep::Push
            # Without an edge, what would go to a PE is a drop of its own.
            @core && @transport ? push(a) : drop(:no_mpls_edge, peer: a.vtep, port: port)
          when Vtep::EncapsL2
            @srv6 ? encaps(a) : drop(:no_srv6_edge, peer: a.vtep, port: port)
          when Vtep::Drop
            log(:debug, "drop #{a.reason}")
            @events.publish(:drop, "drop #{a.reason}#{peer ? " from #{peer}" : ''}#{port ? " on #{port}" : ''}" \
                                   "#{core ? " from core #{core}" : ''}",
                            peer: peer, data: { reason: a.reason.to_s, port: port, core: core }.compact)
          end
        rescue IOError, SystemCallError => e
          log(:warn, "#{a.class.name.split('::').last.downcase}: #{e.message}")
          send_refused(a, e, port: port)
        end
      end

      # A send the kernel refused is a drop: counted, and published as
      # any other. EMSGSIZE is a frame too big for the device it leaves
      # by, too_big as the underlay's mtu check says; anything else
      # (ENETDOWN on a port taken down, ENOBUFS) is send_failed.
      def send_refused(action, error, port:)
        reason = error.is_a?(Errno::EMSGSIZE) ? :too_big : :send_failed
        case action
        when Vtep::Deliver then drop(reason, port: action.port, detail: error.message)
        when Vtep::Tunnel, Vtep::Push, Vtep::EncapsL2 then drop(reason, peer: action.vtep, port: port, detail: error.message)
        end
      end

      # Learned, moved and aged MACs, logged and published as they happen.
      # port or peer is where the MAC is (where it was, for aged);
      # from_port or from_vtep where a moved MAC was before.
      def report_events
        @switch.events.each do |e|
          loc = e.location
          from = e.from
          text = "mac #{e.type} vni #{e.vni} #{e.mac}#{" at #{loc}" if loc}#{" from #{from}" if from}"
          log(:info, text)
          @events.publish(:mac, text, peer: (loc.name if loc&.vtep?),
                                      data: { type: e.type.to_s, vni: e.vni, mac: e.mac.to_s, port: (loc.name if loc&.port?),
                                              from_port: (from.name if from&.port?), from_vtep: (from.name if from&.vtep?) }.compact)
        end
        @switch.events.clear
      end

      def config_event(message, data)
        log(:info, message)
        @events.publish(:config, message, data: data)
      end
    end
  end
end
