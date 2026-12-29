-- Copyright 2026 Kurt Schwehr & Contributors
-- SPDX-License-Identifier: Apache-2.0

namespace DdsProofs.SeqNumBitmap

def wordIdx (idx : Nat) : Nat := idx / 32
def bitPos (idx : Nat) : Nat := 31 - (idx % 32)
def numWords (numBits : Nat) : Nat := (numBits + 31) / 32

theorem wordIdx_lt_8 (idx : Nat) (h : idx < 256) : wordIdx idx < 8 := by
  unfold wordIdx
  omega

theorem bitPos_lt_32 (idx : Nat) : bitPos idx < 32 := by
  unfold bitPos
  have h : idx % 32 < 32 := Nat.mod_lt idx (by omega)
  omega

theorem numWords_le_8 (numBits : Nat) (h : numBits ≤ 256) : numWords numBits ≤ 8 := by
  unfold numWords
  omega

theorem bit_bijection (i j : Nat) (_hi : i < 256) (_hj : j < 256)
    (hw : wordIdx i = wordIdx j) (hb : bitPos i = bitPos j) : i = j := by
  unfold wordIdx at hw
  unfold bitPos at hb
  have hi32 : i % 32 < 32 := Nat.mod_lt i (by omega)
  have hj32 : j % 32 < 32 := Nat.mod_lt j (by omega)
  have hmod : i % 32 = j % 32 := by omega
  have hdi := Nat.div_add_mod i 32
  have hdj := Nat.div_add_mod j 32
  omega

end DdsProofs.SeqNumBitmap
