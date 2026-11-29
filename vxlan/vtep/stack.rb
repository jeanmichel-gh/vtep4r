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

module VXLAN
  module Vtep
    # Which network device sits on which. A VLAN device is on its parent,
    # and a QinQ C-VLAN device on its S-VLAN device. A socket on a parent
    # reads every VLAN's frames, untagged, so a parent and a device above
    # it as two ports would bridge each frame twice. The owner's rule
    # (docs/design/vlan-vni.md): one interface is never both.
    #
    # +lower+ is a callable: a device's name in, the names of the
    # devices directly below it out. NONE sees no stack, for tests and
    # for edges that are not the kernel's.
    module Stack
      NONE = ->(_name) { [] }

      module_function

      # The kernel's answer: /sys/class/net/NAME has a lower_PARENT entry
      # for each device below NAME (measured on Linux 7.0). A device not
      # there has nothing below it.
      def sysfs(root = '/sys/class/net')
        lambda do |name|
          Dir.children(File.join(root, name)).filter_map { |e| e.delete_prefix('lower_') if e.start_with?('lower_') }.sort
        rescue SystemCallError
          []
        end
      end

      # Every device below +name+, nearest first.
      def below(name, lower)
        out = []
        todo = lower.call(name).dup
        until todo.empty?
          n = todo.shift
          next if out.include?(n)

          out << n
          todo.concat(lower.call(n))
        end
        out
      end

      # The first pair of +ports+ where one is below the other, as
      # [below, above]; nil when there is none.
      def conflict(ports, lower)
        ports.each do |above|
          under = below(above, lower)
          hit = ports.find { |p| under.include?(p) }
          return [hit, above] if hit
        end
        nil
      end

      # What vtep4rd answers for such a pair.
      def refusal(under, above)
        "port #{under} is below #{above}: a parent and its VLAN devices are not both ports"
      end
    end
  end
end
