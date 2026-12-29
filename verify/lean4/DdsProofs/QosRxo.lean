-- Copyright 2026 Kurt Schwehr & Contributors
-- SPDX-License-Identifier: Apache-2.0

namespace DdsProofs.QosRxo

structure EndpointQos where
  durability : Nat
  presentationScope : Nat
  coherentAccess : Bool
  orderedAccess : Bool
  deadlineInfinite : Bool
  deadlineNs : Nat
  latencyInfinite : Bool
  latencyNs : Nat
  ownership : Nat
  liveliness : Nat
  leaseInfinite : Bool
  leaseNs : Nat
  reliability : Nat
  destinationOrder : Nat
  deriving DecidableEq

def durLe (aInf : Bool) (aNs : Nat) (bInf : Bool) (bNs : Nat) : Bool :=
  if aInf then bInf else if bInf then true else decide (aNs ≤ bNs)

theorem durLe_refl (inf : Bool) (ns : Nat) : durLe inf ns inf ns = true := by
  cases inf <;> simp [durLe]

theorem durLe_trans (aInf : Bool) (aNs : Nat) (bInf : Bool) (bNs : Nat) (cInf : Bool) (cNs : Nat)
    (h1 : durLe aInf aNs bInf bNs = true) (h2 : durLe bInf bNs cInf cNs = true) :
    durLe aInf aNs cInf cNs = true := by
  cases aInf <;> cases bInf <;> cases cInf <;> simp [durLe] at * <;> omega

def rxoCompatible (offered requested : EndpointQos) : Bool :=
  decide (offered.durability ≥ requested.durability) &&
  decide (offered.presentationScope ≥ requested.presentationScope) &&
  (!requested.coherentAccess || offered.coherentAccess) &&
  (!requested.orderedAccess || offered.orderedAccess) &&
  durLe offered.deadlineInfinite offered.deadlineNs requested.deadlineInfinite requested.deadlineNs &&
  durLe offered.latencyInfinite offered.latencyNs requested.latencyInfinite requested.latencyNs &&
  decide (offered.ownership == requested.ownership) &&
  decide (offered.liveliness ≥ requested.liveliness) &&
  durLe offered.leaseInfinite offered.leaseNs requested.leaseInfinite requested.leaseNs &&
  decide (offered.reliability ≥ requested.reliability) &&
  decide (offered.destinationOrder ≥ requested.destinationOrder)

theorem rxo_reflexive (q : EndpointQos) : rxoCompatible q q = true := by
  simp [rxoCompatible, durLe_refl]

theorem rxo_transitive (a b c : EndpointQos)
    (hab : rxoCompatible a b = true)
    (hbc : rxoCompatible b c = true) :
    rxoCompatible a c = true := by
  simp [rxoCompatible, Bool.and_eq_true] at *
  rcases hab with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩, h8⟩, h9⟩, h10⟩, h11⟩
  rcases hbc with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨g1, g2⟩, g3⟩, g4⟩, g5⟩, g6⟩, g7⟩, g8⟩, g9⟩, g10⟩, g11⟩
  refine ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨?_, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩, ?_⟩
  · omega
  · omega
  · cases hc : c.coherentAccess <;> cases hb : b.coherentAccess <;> cases ha : a.coherentAccess <;> simp_all
  · cases hc : c.orderedAccess <;> cases hb : b.orderedAccess <;> cases ha : a.orderedAccess <;> simp_all
  · exact durLe_trans _ _ _ _ _ _ h5 g5
  · exact durLe_trans _ _ _ _ _ _ h6 g6
  · omega
  · omega
  · exact durLe_trans _ _ _ _ _ _ h9 g9
  · omega
  · omega

end DdsProofs.QosRxo
