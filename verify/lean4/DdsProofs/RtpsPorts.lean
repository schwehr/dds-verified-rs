-- Copyright 2026 Kurt Schwehr & Contributors
-- SPDX-License-Identifier: Apache-2.0

namespace DdsProofs.RtpsPorts

structure PortCfg where
  pb : Nat
  dg : Nat
  pg : Nat
  d0 : Nat
  d1 : Nat
  d2 : Nat
  d3 : Nat

def defaultCfg : PortCfg := ⟨7400, 250, 2, 0, 10, 1, 11⟩

def discoveryMulticastPort (c : PortCfg) (domainId : Nat) : Nat := c.pb + c.dg * domainId + c.d0
def discoveryUnicastPort (c : PortCfg) (domainId participantId : Nat) : Nat := c.pb + c.dg * domainId + c.d1 + c.pg * participantId
def userMulticastPort (c : PortCfg) (domainId : Nat) : Nat := c.pb + c.dg * domainId + c.d2
def userUnicastPort (c : PortCfg) (domainId participantId : Nat) : Nat := c.pb + c.dg * domainId + c.d3 + c.pg * participantId

theorem default_domain_limit (domainId : Nat) :
    discoveryMulticastPort defaultCfg domainId ≤ 65535 ↔ domainId ≤ 232 := by
  unfold discoveryMulticastPort defaultCfg
  simp
  omega

theorem unicast_ports_disjoint_same_domain (c : PortCfg) (dom p1 p2 : Nat)
    (hodd : c.d3 > c.d1 ∧ (c.d3 - c.d1) % 2 = 1 ∧ c.pg % 2 = 0) :
    discoveryUnicastPort c dom p1 ≠ userUnicastPort c dom p2 := by
  unfold discoveryUnicastPort userUnicastPort
  intro heq
  have hmod := congrArg (· % 2) heq
  have hp1 : (c.pg * p1) % 2 = 0 := by rw [Nat.mul_mod, hodd.2.2]; simp
  have hp2 : (c.pg * p2) % 2 = 0 := by rw [Nat.mul_mod, hodd.2.2]; simp
  have h1 : (c.pb + c.dg * dom + c.d1 + c.pg * p1) % 2 = (c.pb + c.dg * dom + c.d1) % 2 := by
    omega
  have h2 : (c.pb + c.dg * dom + c.d3 + c.pg * p2) % 2 = (c.pb + c.dg * dom + c.d3) % 2 := by
    omega
  omega

theorem multicast_ports_disjoint (dom1 dom2 : Nat) :
    discoveryMulticastPort defaultCfg dom1 ≠ userMulticastPort defaultCfg dom2 := by
  unfold discoveryMulticastPort userMulticastPort defaultCfg
  simp
  omega

end DdsProofs.RtpsPorts
