-- Copyright 2026 Kurt Schwehr & Contributors
-- SPDX-License-Identifier: Apache-2.0

namespace DdsProofs.CdrAlign

def alignUp (offset align : Nat) : Nat :=
  if align ≤ 1 then offset
  else if offset % align = 0 then offset
  else offset + (align - offset % align)

theorem alignUp_ge (offset align : Nat) : offset ≤ alignUp offset align := by
  unfold alignUp
  split
  · exact Nat.le_refl offset
  · split
    · exact Nat.le_refl offset
    · exact Nat.le_add_right offset _

theorem alignUp_mod (offset align : Nat) (h : align > 0) :
    alignUp offset align % align = 0 := by
  unfold alignUp
  split
  · next h1 =>
    have ha : align = 1 := Nat.le_antisymm h1 h
    subst ha
    exact Nat.mod_one offset
  · split
    · next hr => exact hr
    · next h1 hr =>
      have hlt : offset % align < align := Nat.mod_lt offset h
      have hmod : (offset + (align - offset % align)) % align =
          (offset % align + (align - offset % align)) % align := by
        rw [Nat.add_mod]
        have : (align - offset % align) % align = align - offset % align := by
          apply Nat.mod_eq_of_lt
          have hpos : 0 < offset % align := Nat.pos_of_ne_zero hr
          omega
        rw [this]
      rw [hmod]
      have hsum : offset % align + (align - offset % align) = align := by omega
      rw [hsum, Nat.mod_self]

theorem alignUp_tight (offset align : Nat) (h : align > 0) :
    alignUp offset align < offset + align := by
  unfold alignUp
  split
  · omega
  · split
    · omega
    · next h1 hr =>
      have hpos : 0 < offset % align := Nat.pos_of_ne_zero hr
      omega

end DdsProofs.CdrAlign
