# Bug, Specification Inconsistency & Toolchain Cliff Tracker (`dds-verified-rs`)

All defects discovered during construction of `dds-verified-rs`, inconsistencies or ambiguities found in OMG DDS / RTPS / TSN / RPC / Monitoring specifications (or external implementations), and verification toolchain limitations are logged here.

---

## 1. `dds-verified-rs` Implementation Bugs

| ID | Severity | Discovering Layer | Location | Summary | Root Cause & Reproducer | Status |
|---|---|---|---|---|---|---|
| *(none yet — Stage 0 bootstrap)* | | | | | | |

---

## 2. OMG Specification & External Implementation Inconsistencies

| ID | Spec / Target | Section / File | Summary | Details & Impact | Handling in `dds-verified-rs` |
|---|---|---|---|---|---|
| **SPEC-001** | OMG DDS-Monitoring 1.0 Beta2 | `monitoring_resource.idl` lines 59, 72 | Typo `ResourceInmutableState` / `inmutable_state` | Normative OMG IDL defines `struct ResourceInmutableState` and field `inmutable_state` instead of `ResourceImmutableState` / `immutable_state`. | Rust API exposes clean `ResourceImmutableState` (`immutable_state`) while supporting CDR/wire compatibility and documenting the IDL alias. |
| **SPEC-002** | OMG DDS-TSN 1.0 | `dds-tsn_configuration_example_deployment_design.xml` lines 9–31 | Copy-paste duplicate `<hostname>Host3</hostname>` | Nodes `Host_3`, `Host_4`, and `Host_5` in OMG's normative example deployment XML all declare `<hostname>Host3</hostname>`, breaking naive hostname uniqueness checks. | XML parser distinguishes logical `<node name="...">` (unique per `node_library`) from `<hostname>` and emits a structured validation diagnostic on duplicate hostnames. |
| **SPEC-003** | OMG DDS 1.4 vs DDS-Monitoring 1.0 Beta2 | `dds_dcps.idl` lines 80–92; `monitoring_dds_status.idl` lines 17–29 | Non-contiguous `StatusKind` bitmask (bits 3 and 4 omitted) | Both IDLs jump directly from `REQUESTED_DEADLINE_MISSED_STATUS = 1 << 2` to `OFFERED_INCOMPATIBLE_QOS_STATUS = 1 << 5`, omitting bit positions `3` and `4` (historical DDS 1.0/1.2 `DATA_ON_READERS`/`SAMPLE_LOST` renumbering). | `StatusKind` preserves the exact normative bit positions (`0..=2`, `5..=14`) and rejects/masks undefined bits cleanly without assuming contiguous `0..13`. |

---

## 3. Verification Toolchain Bugs, Probes & Cliffs

| ID | Tool | Component | Summary | Details & Workaround | Status |
|---|---|---|---|---|---|
| **TOOL-001** | Creusot (`cargo-creusot`) | Host toolchain probe | Not installed on host (`creusot` / `why3` missing) | Probed `PATH`, `~/.cargo/bin`, `~/.local/opt` during Stage 0 bootstrap; Creusot/Why3 is absent on this host. | Documented; active verification relies on Verus + Kani/CaDiCaL + ESBMC + Charon/Aeneas + Lean 4. |
| **TOOL-002** | CaDiCaL standalone (`cadical`) | Host toolchain probe | Standalone `cadical` CLI absent; embedded in Kani `0.69.0` | Standalone `cadical` binary is not on `PATH`, while AWS Kani `0.69.0` embeds CaDiCaL (`--solver cadical`, default solver) alongside Kissat and MiniSat. | Exercised via Kani `--solver cadical` and solver comparison benchmark. |
