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

# What a test of a capture's fields asks of them (routescope
# docs/design/vtep-capture.md): they cover the octets once, in order, and
# each leaf holds the octets at its place. A group whose children all
# carry a mask over the group's own octets is one leaf, and each mask
# picks its child's value out of those octets.
module Capture_Check
  def leaves(fields)
    fields.flat_map do |f|
      kids = f[:children] || []
      if kids.empty? || bit_group?(f) then [f]
      else leaves(kids)
      end
    end
  end

  def bit_group?(field)
    kids = field[:children] || []
    !kids.empty? && kids.all? { |k| k[:mask] && k[:offset] == field[:offset] && k[:length] == field[:length] }
  end

  def octet_value(octets)
    octets.unpack('C*').inject(0) { |a, b| (a << 8) | b }
  end

  # Sibling bit fields over the same octets, as an IP header's version
  # and header length, count once.
  def assert_covers(octets, fields, offset = 0)
    at = offset
    last = nil
    leaves(fields).each do |f|
      wire = octets.byteslice(f[:offset] - offset, f[:length])
      if f[:mask]
        assert_equal masked(wire, f[:mask]), f[:value], f[:name]
        same = last && last[:mask] && last.values_at(:offset, :length) == f.values_at(:offset, :length)
        last = f
        next if same
      else
        last = f
        assert_value(wire, f)
      end
      assert_equal at, f[:offset], f[:name]
      assert_masks(wire, f) if bit_group?(f)
      at += f[:length]
    end
    assert_equal offset + octets.bytesize, at
  end

  def assert_value(wire, field)
    if field[:value].is_a?(Integer)
      assert_equal octet_value(wire), field[:value], field[:name]
    elsif field.key?(:value)
      assert_equal wire.unpack1('H*'), field[:value], field[:name]
    end
  end

  def masked(wire, mask) = (octet_value(wire) & mask) >> mask.to_s(2).reverse.index('1')

  def assert_masks(wire, group)
    word = octet_value(wire)
    group[:children].each { |k| assert_equal masked(wire, k[:mask]), k[:value], k[:name] }
    assert_equal word & ((1 << (8 * wire.bytesize)) - 1),
                 group[:children].sum { |k| k[:mask] } & word, "#{group[:name]}: the masks cover the octets"
  end
end
