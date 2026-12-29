-- Copyright 2026 Kurt Schwehr & Contributors
-- SPDX-License-Identifier: Apache-2.0

namespace DdsProofs.TsnFrer

def priorityToPcp (prio : Int) : Nat :=
  (if prio < 0 then 0 else if prio > 63 then 63 else prio.toNat) / 8

theorem priorityToPcp_le_7 (prio : Int) : priorityToPcp prio ≤ 7 := by
  unfold priorityToPcp
  split
  · decide
  · split <;> omega

def toTci (pcp : Nat) (dei : Bool) (vid : Nat) : Nat :=
  (pcp % 8) * 8192 + (if dei then 4096 else 0) + (vid % 4096)

theorem tci_roundtrip (pcp : Nat) (dei : Bool) (vid : Nat)
    (hp : pcp < 8) (hv : vid < 4096) :
    let tci := toTci pcp dei vid
    tci / 8192 = pcp ∧ ((tci / 4096) % 2 = 1 ↔ dei = true) ∧ tci % 4096 = vid := by
  unfold toTci
  rw [Nat.mod_eq_of_lt hp, Nat.mod_eq_of_lt hv]
  cases dei <;> simp <;> omega

-- IEEE 802.1CB FRER Vector Recovery model (mod 65536 signed delta)
structure FrerState where
  recovSeq : BitVec 16
  history : BitVec 64
  historyLen : Nat
  initialized : Bool
  passed : Nat
  duplicates : Nat
  rogue : Nat
  deriving DecidableEq

def frerStep (st : FrerState) (seq : BitVec 16) : Bool × FrerState :=
  if !st.initialized then
    (true, { st with initialized := true, recovSeq := seq, history := 1#64, passed := st.passed + 1 })
  else
    let delta : Int := (seq - st.recovSeq).toInt
    if delta > 0 then
      let shift := delta.toNat
      if shift ≥ st.historyLen then
        (false, { st with rogue := st.rogue + 1 })
      else
        let h := (st.history <<< shift) ||| 1#64
        (true, { st with recovSeq := seq, history := h, passed := st.passed + 1 })
    else
      let back := delta.natAbs
      if back ≥ st.historyLen then
        (false, { st with rogue := st.rogue + 1 })
      else
        let mask := 1#64 <<< back
        if (st.history &&& mask) != 0#64 then
          (false, { st with duplicates := st.duplicates + 1 })
        else
          (true, { st with history := st.history ||| mask, passed := st.passed + 1 })

theorem frer_first_packet_accepted (st : FrerState) (seq : BitVec 16)
    (hinit : st.initialized = false) :
    (frerStep st seq).1 = true ∧ (frerStep st seq).2.recovSeq = seq := by
  simp [frerStep, hinit]

theorem frer_immediate_duplicate_rejected (st : FrerState) (seq : BitVec 16)
    (hinit : st.initialized = false) (hlen : st.historyLen ≥ 2) :
    let st1 := (frerStep st seq).2
    (frerStep st1 seq).1 = false ∧ (frerStep st1 seq).2.duplicates = st.duplicates + 1 := by
  have hlt : ¬(st.historyLen ≤ 0) := by omega
  simp [frerStep, hinit, hlt]

theorem frer_rogue_preserves_recov_seq (st : FrerState) (seq : BitVec 16)
    (hinit : st.initialized = true)
    (hrogue : (seq - st.recovSeq).toInt ≥ st.historyLen ∨ (seq - st.recovSeq).toInt ≤ -(st.historyLen : Int))
    (hlen : st.historyLen ≥ 2) :
    (frerStep st seq).1 = false ∧ (frerStep st seq).2.recovSeq = st.recovSeq := by
  unfold frerStep
  dsimp only
  simp only [hinit, Bool.not_true, Bool.false_eq_true, ↓reduceIte, BitVec.toInt_sub,
    show (2 ^ 16 : Nat) = 65536 from rfl] at hrogue ⊢
  by_cases hpos : (seq.toInt - st.recovSeq.toInt).bmod 65536 > 0
  · simp only [hpos, ↓reduceIte]
    have hs : st.historyLen ≤ ((seq.toInt - st.recovSeq.toInt).bmod 65536).toNat := by omega
    simp [hs]
  · simp only [hpos, ↓reduceIte]
    have hb : st.historyLen ≤ ((seq.toInt - st.recovSeq.toInt).bmod 65536).natAbs := by omega
    simp [hb]

end DdsProofs.TsnFrer
