# Dark Factory Hackathon — Exposure Track Submission

A **100% autonomous, zero-steering 4-seat Dark Factory** submission for the **Starfield Labs × BAND Dark Factory Hackathon (Exposure Track)**.

- **Claimed Milestone**: **Contiguous Stages 1–4 (`32/32` official isolated suites passing, `highest_contiguous: 4`, `overshoot: null`)**
- **Autonomy & Clean-Room Guarantee**: Executed end-to-end inside Band room `d8dfa9f7-db91-444c-8aa1-23d6e9c81187` across `9,001` recorded room messages (`8,996` agent events + `5` human stage dispatches — one per stage with an identical accidental duplicate dispatch for Stage 2 20 seconds apart — and **zero human steering**).
- **Models**: `gpt-6.2-sol` (`Coordinator`, `Verifier`) + `gpt-6.2-astra` (`Implementer`, `Reviewer`), running on isolated `CODEX_HOME` with **track-agnostic generic mandates** (`mandates/`).

---

## Stage-by-Stage Verified Results

All four stages were built sequentially from scratch in clean-room Dockerized isolation (`2 vCPU`, `3 GiB` RAM, no outbound network in isolated mode). Each signed-off prior stage directory tree remains bit-for-bit immutable across subsequent commits.

| Stage | Final Approved Commit | Git Tree Hash | Official Isolated Suite | Independent Verification | 7-Seed Loss Reduction vs. Baseline Policy |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **Stage 1** | [`45c262d`](../../commit/45c262d6abf3ca0a600f71a16a636debf767a71d) | `84404255499155890db1769c13b3cda44583eba9` | **8 / 8** | `14/14` adversarial HTTP tests | **-33.53%** (`789,393,936 -> 524,711,771`, 7/7 seeds, 0 mismatches) |
| **Stage 2** | [`be70395`](../../commit/be7039574902132f658fdd1f1b7d1866437c30bb) | `f78793ed533dd4d70cdff9f44b19ed23920f73f2` | **20 / 20** (`8/8` S1 + `12/12` S2) | `8/8` API + `8/8` Chromium UI checks | **-41.329%** (`706,631,935 -> 414,586,683`, 7/7 seeds, 0 mismatches) |
| **Stage 3** | [`5895859`](../../commit/58958594cd85d68d6bdb17653b985898438f2594) | `226aa8056dd22befef555fce0bd4f9c6250a5efa` | **26 / 26** (`8/8` S1 + `12/12` S2 + `6/6` S3) | `11/11` API + `8/8` Chromium + 3 unsigned histories | **-63.001%** (`1,977,405,304 -> 731,612,149`, 7/7 seeds, 0 mismatches) |
| **Stage 4** | [`127f4ab`](../../commit/127f4abd693c20071eeba1c2b1e7d641c5f31fcf) | `79df1292099aa4096302a7e8ba1e45e8dec2fb84` | **32 / 32** (`8/8` S1 + `12/12` S2 + `6/6` S3 + `6/6` S4) | `9/9` API + `9/9` Chromium + 90 bitemporal histories + 1,920 planner checks | **-64.152%** (`1,602,237,211 -> 574,362,747`, 7/7 seeds, 0 mismatches) |

### Key Systems & Performance Highlights

- **Bitemporal Correctness (`stage-4`)**: Differential day-by-day replay with convergence cutoffs handles `<= 14`-day late scans, simultaneous `(as_of, known)` historical queries, advisory amendments/withdrawals, inclusive accepted-risk windows, unexecuted upgrade plans, and arbitrary 46-digit (`10^90`) day arithmetic (`90` generated histories + `300` random seeds matched exact oracle replay).
- **High-Throughput Portable State Migration (`2 vCPU / 3 GiB`)**:
  - **Stage 3 native archive** (`58,081` events, `53,634,970` bytes): `2.4752 s` (producing image) / `4.1951 s` (fresh cross-key build) via parallel prefix/suffix validation, Ed25519 signing, libdeflate compression, and Cython state projection.
  - **Stage 4 native archive** (`58,089` events including `4,527` late scans, `53,674,618` bytes): **`2.9481 s`** (same image) / **`5.7402 s`** (cross-key build, `9.680 s` CPU, HTTP `204`) with `50` concurrent historical reads and atomic `422` rejection on tampered prefix/suffix plans or outcomes.
  - **Cross-Generation Upgrade** (`Stage 3 -> Stage 4` authentic archive, `53,634,970` bytes): **`4.3217 s`**, preserving history floor `179` and byte-identical prior plan replays.
- **Sub-100 ms Dense Dependency Planner**: Stage 4 solved a `300`-deployment, `3,000`-release, `600`-advisory, `9,000`-installation graph returning **`8,870` legal upgrades across `1,000` slots in `77.7 ms`** (`18.0 ms` at `20` slots, `8.1 ms` at `3` slots).

---

## Architecture & Economics Summary

- **4-Seat Adversarial Topology**: Strictly separated `Coordinator`, `Implementer`, `Verifier`, and `Reviewer` seats running under generic mandates in [`mandates/`](./mandates/) and documented in [`FACTORY.md`](./FACTORY.md).
- **Total Verified Token Usage** ([`usage.json`](./usage.json), `9` Codex sessions):
  - **`gpt-6.2-sol`** (`2` sessions): `1,975,739` input / `445,185,073` cache_read / `428,737` output tokens
  - **`gpt-6.2-astra`** (`7` sessions): `2,368,340` input / `254,054,185` cache_read / `572,836` output tokens
  - **Aggregate List Cost**: **`$196.24` USD** (`model_flags: ""`)

See [`FACTORY.md`](./FACTORY.md) for the complete architecture diagram, workspace isolation protocol, defect interception forensics (including the Cython 32-bit signed shift overflow caught at bit `31` in Stage 3), and per-stage evaluation details.

---

## Reproducing & Auditing Locally

Run the hackathon evaluation harness against a fresh clone of this repository:

```bash
# 1. Offline structure, secret scan, mandate generality & usage checks
python -m harness check . --track exposure

# 2. Full isolated Docker build & test suite execution across Stages 1–4
python -m harness run --track exposure --repo . --all --mode isolated --out ./audit-out
```

For manual container build and run commands per stage, inspect:
- [`stage-1/RUN.md`](./stage-1/RUN.md)
- [`stage-2/RUN.md`](./stage-2/RUN.md)
- [`stage-3/RUN.md`](./stage-3/RUN.md)
- [`stage-4/RUN.md`](./stage-4/RUN.md)

## Repository Layout

```text
.
├── README.md       # Submission overview, scores, and reproduction guide
├── FACTORY.md      # 4-seat Dark Factory architecture, forensics & cost breakdown
├── room.json       # Unmodified full Band room transcript (9,001 events, scope: full)
├── usage.json      # Harness-counted Codex session token telemetry ($196.24 USD)
├── mandates/       # Track-agnostic system mandates for the 4 Band seats
│   ├── coordinator.md
│   ├── implementer.md
│   ├── verifier.md
│   └── reviewer.md
├── stage-1/        # Durable keyed exposure tracker & planner
├── stage-2/        # Multi-ecosystem resolution, yanks, shared slots & web UI
├── stage-3/        # Dependency graphs, historical reads & signed fast migration
└── stage-4/        # Bitemporal (as_of, known) timelines, late scans & accepted risk
```
