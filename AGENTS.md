# AGENTS.md

Instructions for AI coding agents working in `dds-verified-rs`.

## Overview

`dds-verified-rs` is a verification-first, zero-external-dependency, pure-Rust implementation of the OMG Data Distribution Service (**DDS 1.4**, `formal/15-04-10`) and **DDSI-RTPS 2.5** (`formal/22-09-01`) wire protocol, together with **DDS-TSN 1.0** (`formal/23-xx-xx` / Time-Sensitive Networking), **DDS-RPC 1.0** (`formal/17-04-01`), and **DDS-Monitoring 1.0 Beta2**, exposed across **Rust**, **C17 ABI**, **C++20**, **Python 3**, **TypeScript/Node.js**, and **Kotlin/JVM**.

## Prompt & Decision Ledger (`LEDGER.md`)

Agents **must** record **all user prompts** (except prompts that only ask to commit a change) and **all non-trivial engineering, design, testing, verification, or workflow decisions** in `LEDGER.md` at the repository root.

### Format

`LEDGER.md` is an append-only **JSON Lines (JSONL)** file:
- One compact, single-line valid JSON object per line.
- UTF-8 encoded, LF (`\n`) line endings, with a trailing newline.
- **No** Markdown headings, prose, code fences, or multi-line pretty-printed JSON inside `LEDGER.md`, so standard JSONL tools (`jq`, Python `json.loads`) can parse it directly and line-by-line appends remain safe.

### Schema

Required fields on every line:
- `date` (string): ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, e.g. `date -u +%Y-%m-%dT%H:%M:%SZ`).
- `type` (string): `"prompt"` or `"decision"`.
- `content` (string): verbatim user prompt text when `type` is `"prompt"` (redacting any secrets or credentials if pasted); concise statement of the decision when `type` is `"decision"`.

Optional fields (recommended for `"decision"`):
- `rationale` (string): brief explanation of why this option was chosen and alternatives considered.
- `files` (array of strings): repository-relative paths affected.
- `agent` (string): agent, model, or tool identifier.

### Workflow Rules

- Append a `"prompt"` line when starting work on each user prompt (except commit-only prompts).
- Append a `"decision"` line whenever making a non-trivial technical, API, compatibility, verification, or workflow decision, and after each adversarial review stage.
- Append-only: never delete, reorder, or rewrite prior lines (except fixing invalid JSON introduced in the current uncommitted change).
- Never log secrets, credentials, tokens, or private keys.
- Validate `LEDGER.md` after every edit:

```bash
python3 -c 'import json; [json.loads(line) for line in open("LEDGER.md", encoding="utf-8") if line.strip()]'
```

## Non-Negotiable Engineering & Verification Gates

1. **Pure Rust, Zero External Runtime Dependencies:**
   - Runtime crates (`dds-primitives`, `dds-core`, `dds-rpc`, `dds-monitoring`, `dds-ffi`) must have **zero external Cargo dependencies** (`core`/`alloc`/`std` only), verified by `cargo tree`.
   - `#![forbid(unsafe_code)]` is mandatory on every crate except `dds-ffi`.
2. **Verification-First Coding Idioms (Lessons from `lerc-spork`):**
   - Keep `crates/dds-primitives` strictly `#![no_std]` with zero `alloc` and zero `unsafe` so `charon` + `aeneas` can extract the real crate cleanly without multi-GB `.llbc` blowup (`TOOL-008`).
   - Use cursor slices (`SliceReader` / `SliceWriter`) instead of `FnOnce(&mut [u8])` closures in CDR/RTPS/TSN codecs so Verus achieves maximal coverage without `external_body` adapters.
   - Never use `|_|` wildcard closures inside `#[verus_spec]`, never pass `--cfg verus_keep_ghost_body` on `const fn`, avoid Rust 2024 `if a && let Some(...)` inside Verus contexts, and never use `admit()` or `assume()` in production code. Isolate any missing `vstd` stdlib specs in `verus_std_specs.rs`.
   - Default AWS Kani to `--solver cadical` with unwinding assertions **enabled** (never `--no-unwinding-checks`). Guard `std::panic::catch_unwind` at the FFI boundary under `#[cfg(not(kani))]`.
3. **Coverage, Fuzzing, Mutation, and Toolchain Gates:**
   - **> 99.0% line and function coverage** across all production crates using `rustc` sysroot `llvm-cov` (`$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-cov`).
   - Run Verus, AWS Kani (with CaDiCaL + solver comparison), ESBMC, Charon/Aeneas + Lean 4 (`0 sorry`, `#print axioms` audit), Miri (Stacked + Tree Borrows), Clang `libFuzzer` + ASan/UBSan, mutation testing, and micro/macro benchmarks.
   - Zero `cargo clippy --workspace --all-targets -- -D warnings` warnings and clean `cargo fmt --check`.
4. **Bug & Spec-Inconsistency Tracking (`BUGS.md`):**
   - Document every bug in `dds-verified-rs`, every OMG specification inconsistency/ambiguity or external implementation bug, and every verification toolchain cliff in `BUGS.md`.
5. **Copyright & Spec Hygiene:**
   - Never commit copyrighted OMG PDFs, IDL files, or XSD files into the repository. Cite section/table numbers and canonical `https://www.omg.org/spec/...` URLs only.
6. **Multi-Model Adversarial Reviews & Living Paper:**
   - At the end of each development stage, run at least two adversarial code/spec/proof reviews using distinct LLM models, resolve findings, update `papers/dds_verification/paper.qmd` and `LEDGER.md`, and commit at each logical milestone.
