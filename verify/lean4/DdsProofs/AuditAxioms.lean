import DdsProofs

#print axioms DdsProofs.CdrAlign.alignUp_ge
#print axioms DdsProofs.CdrAlign.alignUp_mod
#print axioms DdsProofs.CdrAlign.alignUp_tight

#print axioms DdsProofs.SeqNumBitmap.wordIdx_lt_8
#print axioms DdsProofs.SeqNumBitmap.bitPos_lt_32
#print axioms DdsProofs.SeqNumBitmap.numWords_le_8
#print axioms DdsProofs.SeqNumBitmap.bit_bijection

#print axioms DdsProofs.RtpsPorts.default_domain_limit
#print axioms DdsProofs.RtpsPorts.unicast_ports_disjoint_same_domain
#print axioms DdsProofs.RtpsPorts.multicast_ports_disjoint

#print axioms DdsProofs.QosRxo.durLe_refl
#print axioms DdsProofs.QosRxo.durLe_trans
#print axioms DdsProofs.QosRxo.rxo_reflexive
#print axioms DdsProofs.QosRxo.rxo_transitive

#print axioms DdsProofs.TsnFrer.priorityToPcp_le_7
#print axioms DdsProofs.TsnFrer.tci_roundtrip
#print axioms DdsProofs.TsnFrer.frer_first_packet_accepted
#print axioms DdsProofs.TsnFrer.frer_immediate_duplicate_rejected
#print axioms DdsProofs.TsnFrer.frer_rogue_preserves_recov_seq
