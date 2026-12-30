# `dds-verified-rs`

A verification-first, zero-external-dependency, pure-Rust implementation of the OMG **Data Distribution Service (DDS 1.4)** and **DDSI-RTPS 2.5** wire protocol, including **DDS-TSN 1.0**, **DDS-RPC 1.0**, and **DDS-Monitoring 1.0 Beta2**, with client bindings in **C++20**, **Python 3**, **TypeScript/Node.js**, and **Kotlin/JVM**.

## Architecture

- `crates/dds-primitives`: `#![no_std]`, zero `alloc`, `#![forbid(unsafe_code)]` core value types, CDR/PL_CDR cursors, RTPS wire headers/bitmaps, DDS QoS RxO matrix, and DDS-TSN IEEE 802.1Q/802.1CB primitives (extracted directly via Charon + Aeneas).
- `crates/dds-core`: `#![forbid(unsafe_code)]` DDS 1.4 DCPS entities, bounded `HistoryCache`, Annex B SQL `ContentFilteredTopic`, RTPS 2.5 stateful/stateless endpoints + SPDP/SEDP discovery, InProcess/UDP/TSN transports.
- `crates/dds-rpc`: `#![forbid(unsafe_code)]` OMG DDS-RPC 1.0 request/reply correlation (`SampleIdentity`, `RequestHeader`, `ReplyHeader`, `RemoteExceptionCode`).
- `crates/dds-monitoring`: `#![forbid(unsafe_code)]` OMG DDS-Monitoring 1.0 Beta2 telemetry, statistics, logging, and administration over an isolated monitoring domain.
- `crates/dds-ffi`: Generation-checked C17 ABI (`include/dds_verified.h`), audited by AWS Kani and Miri.
- `crates/dds-bench`: Pure-Rust micro and macro performance & cold-heap `/proc/self/status` memory scaling benchmarks.
- `bindings/`: C++20 (`cpp/`), Python 3 (`python/`), TypeScript/Node.js (`typescript/`), and Kotlin/JVM (`kotlin/`).
- `verify/`: Verus, AWS Kani (CaDiCaL), ESBMC, Charon/Aeneas + Lean 4, Miri, `llvm-cov`, Clang `libFuzzer`, and mutation testing scripts.
- `papers/dds_verification/`: Quarto academic paper documenting lessons learned for safety, performance, memory usage, compliance, debugability, and usability.
