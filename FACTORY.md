# Dark Factory Architecture & Forensic Report

This document details how our four-seat autonomous software factory built, adversarially verified, debugged, and shipped all four stages of the **Exposure Track** (`2026-12-16T14:20:51Z` to `2026-12-17T04:55:31Z`) with zero human code edits and zero mid-run steering.

---

## 1. Four-Seat Topology & Role Separation

Each seat runs as a dedicated remote Band agent backed by a headless `band-sdk` `CodexAdapter` runner (`turn_timeout_s=3600.0`, `turn_settle_timeout_s=15.0`) with distinct Git identities (`<seat>@factory.local`), separate per-seat scratch workspaces, and strict edit boundaries:

| Seat | Band Agent ID | Model / Effort | Room Events | Hard Boundaries & Ownership |
| :--- | :--- | :--- | :---: | :--- |
| **Coordinator** | `31164596-3916-49bf-afe5-292160ba7dcc` | `gpt-6.2-sol` (`high`) | `2,302` | Stage decomposition, task routing, exact-SHA gatekeeping, clean-tree enforcement, final owner summaries. **Never writes or edits service code.** |
| **Implementer** | `e804a507-fa0d-4698-9110-1b2055ddb823` | `gpt-6.2-astra` (`xhigh`) | `3,527` | Architecture, Python/Cython/SQLite implementation, Docker packaging, local differential benchmarks, clean single-stage commits inside `stage-N/`. |
| **Verifier** | `974ca4d9-c0a8-45a2-b061-0eb83f50b27c` | `gpt-6.2-sol` (`high`) | `2,038` | Detached clean checkout verification, locked `harness run --mode isolated`, independent adversarial API & Chromium UI tests, 7-seed quarter simulations, `2 vCPU / 3 GiB` import stress tests. **Never edits `result/`.** |
| **Reviewer** | `7e1a884e-de02-4152-9041-8830e5418642` | `gpt-6.2-astra` (`high`) | `1,129` | Line-by-line spec audit, frozen prior-stage tree hash verification, independent differential oracle scripts, explicit SHA-locked release approval or block. **Never edits `result/`.** |

```text
  Human Owner (5 stage dispatches only — 0 steering)
        │
        ▼
  Band Room (d8dfa9f7-db91-444c-8aa1-23d6e9c81187)
   ├── @Coordinator (gpt-6.2-sol) ──▶ Decomposes spec & enforces SHA gates
   ├── @Implementer (gpt-6.2-astra) ─▶ Builds stage-N/, commits clean SHAs
   ├── @Verifier    (gpt-6.2-sol) ───▶ Clones exact SHA, runs isolated harness + external stress suites
   └── @Reviewer    (gpt-6.2-astra) ─▶ Audits diff + prior trees + writes independent differential checks
```

---

## 2. Physical Isolation, Rehearsal & Clean-Room Protocol

1. **Workspace & State Separation**:
   - **Submission Repo (`result/`)**: Contains only `mandates/`, immutable stage trees (`stage-1/`..`stage-4/`), unmodified `room.json`, `usage.json`, `README.md`, and `FACTORY.md`.
   - **Per-Seat Scratch Spaces (`runtime-workspaces/{coordinator,implementer,verifier,reviewer}/`)**: Isolated per-seat working directories prevent Verifier or Reviewer reproduction fixtures from ever polluting the submission working tree.
   - **Off-Repo Evidence Store (`checks/`)**: Retained all detached verification logs, adversarial suites, benchmark `.jsonl` files, Chromium logs, and SHA-specific reviewer sign-off reports outside Git.
   - **Isolated `CODEX_HOME`**: Cleaned of rehearsal session/memory/SQLite state immediately before the Exposure clean-room launch (`9` fresh Codex rollout files total).
2. **Track-Agnostic Generic Mandates (`mandates/`)**:
   - All four mandate files (`git` tree `6c14db4b8d43086300bd9d1ef298fdab87f6b4c6`) contain zero challenge-specific vocabulary. They were first validated end-to-end on **`Toy` Stage 1** (Band room `73b5ea45`, commit `0fcc314`, passing `harness check --track toy` and `100%` of `harness run --track toy --stage 1 --mode isolated`), then executed verbatim on **Exposure** (`d8dfa9f7`).
3. **Immutable Stage Tree Policy**:
   - Starting Stage 2+, every commit had to add/modify ONLY the active `stage-N/` folder and prove byte-identical Git tree SHA match on every earlier stage (`84404255499155890db1769c13b3cda44583eba9` for `stage-1/`, `f78793ed533dd4d70cdff9f44b19ed23920f73f2` for `stage-2/`, `226aa8056dd22befef555fce0bd4f9c6250a5efa` for `stage-3/`).

---

## 3. Adversarial Verification & Real Defect Interceptions

Our factory never relied on official harness passes alone: `@Verifier` and `@Reviewer` repeatedly withheld sign-off even when `harness run --mode isolated` returned 100% green if independent edge-case, concurrency, portability, or performance stress tests uncovered a flaw.

### Stage 1 (`e547293` -> `5fd4283` -> `e438829` -> `4f2b837` -> `45c262d`)
- **`e547293` -> `5fd4283`**: Enforced verification of imported plan outcomes against their historical fleet state before snapshot acceptance.
- **`5fd4283` -> `e438829`**: Enforced §4 precedence so invalid `GET` request bodies are rejected only after caller authentication and resource visibility checks.
- **`e438829` -> `4f2b837`**: Exposed top-level `status: "ok"` readiness payload required on `/health`.
- **Reviewer Block on `4f2b837` -> Fixed in `45c262d`**: Although `4f2b837` passed `8/8` official isolated checks and `13/13` external tests (`-33.53%` 7-seed loss), `@Reviewer` blocked release after constructing a 4-step §12 idempotency attack (`stage-1/service.py:178`):
  1. Flag an unpublished advisory `A` with idempotency key `flag` -> returns `404 not_found` **before** journaling the refusal.
  2. Publish `A` using a different key -> `201`.
  3. Retry the original request with identical path, body, caller, and key `flag` -> wrongly returned `200` and mutated `exploited_day = 0` instead of replaying `404 not_found`.
  Commit `45c262d` durably journaled valid keyed refusals, cleared `8/8` official + `14/14` independent tests, and received sign-off.

### Stage 2 (`be70395`)
- **First-commit sign-off**: Preserved Stage 1 tree `84404255499155890db1769c13b3cda44583eba9`, passed `20/20` official isolated checks (`8/8` S1 + `12/12` S2, `overshoot=null`), `8/8` independent API tests, `8/8` Playwright Chromium UI tests, `50,000` Crane version comparator checks, `400` mixed plain/wren fleet slot-fill checks, and reduced 7-seed aggregate loss by **`41.329%`** (`706,631,935 -> 414,586,683`, `0` mismatches).
- **Reviewer Bottleneck Observation**: `@Reviewer` explicitly noted that the `55,746,137`-byte, `58,081`-event Stage 2 snapshot import took `9.1371 s – 9.8998 s` under `2 vCPU / 3 GiB`, leaving only `0.1002 s` headroom below the 10-second limit — motivating the high-speed Stage 3 redesign.

### Stage 3 (`ad5a2e7` -> `bcf928a` -> `5f8e514` -> `c4a164d` -> `efb3471` -> `e0e2708` -> `5895859`)
1. **Plan Replay & Dual-Producer Scan-Order Divergence (`ad5a2e7` -> `bcf928a` -> `5f8e514` -> `c4a164d`)**:
   - Hardened unsigned native plan replay across intermediate restarts and restores (`c4a164d`), verifying all 27 possible split positions in a 28-event journal and proving that live vs. restored Stage 3 producers traversing dependency bundles in different scan orders can legally issue distinct row sets (`4` vs `3` rows sharing a 2-slot prefix) while replaying original bytes identically.
2. **Foreign-Key 53.6 MB Archive Optimization (`c4a164d` -> `efb3471` -> `e0e2708`)**:
   - Under shared-core `2 vCPU / 3 GiB` quota contention, foreign-key import on `efb3471` hit `29.1020 s` (`54.5661 s` CPU). `e0e2708` introduced parallel prefix/suffix validation workers, Ed25519 signing, libdeflate decompression, and Cython state projection, dropping the `53,635,126`-byte (`58,081`-event) cross-key restore down to **`3.9829 s – 4.2961 s`** (`2.0294 s – 2.4752 s` same-build).
3. **Reviewer Catch of Cython 32-Bit Signed Shift Overflow (`e0e2708` -> `5895859`)**:
   - While `e0e2708` passed `26/26` official isolated checks cleanly, `@Verifier`'s independent shared seed `211013` crashed with `KeyError: 'ADV-0226'` (`planner.py:102`) and seeds `266093` / `331013` exited with status `1`.
   - `@Reviewer` traced the exact compiled bug to `stage-3/fleet.py:66`: Cython lowered `1 << len(self.issues)` into a 32-bit C shift, emitting **`-2147483648`** at the 32nd advisory (bit `31`), wrapping back to **`1`** at bit `32` and bit `64`, corrupting pre-publication release coverage to `-1`, and raising `IndexError` at `fleet.py:297` on scan.
   - Commit `5895859` switched compiled publication bitmasks to arbitrary-precision `operator.lshift`, passing independent bit `31, 32, 63, 64` assertions, a `600`-advisory single-package stress test, all `26/26` official checks, and all `7/7` benchmark seeds (`-63.001%` loss: `1,977,405,304 -> 731,612,149`).

### Stage 4 (`127f4ab`)
- **Clean first-commit sign-off** (`3,750` lines across `21` files added strictly under `stage-4/`, preserving Stage 1–3 trees unchanged).
- Built differential day-by-day bitemporal state propagation (`stage-4/history4.py`, `fleet.py`, `dependencies.py`, `planner.py`, `service.py`) with convergence cutoffs for `<= 14`-day backdated scans, simultaneous `(as_of, known)` historical queries, advisory amendments/withdrawals, inclusive risk acceptances (`accepted_until`), failed upgrade executions, and Stage 3 floor-`179` migration.
- Verified with zero failures across:
  - **`32 / 32`** official isolated checks (`8/8` S1 + `12/12` S2 + `6/6` S3 + `6/6` S4, `overshoot=null`),
  - **`9 / 9`** independent API suites (`107` two-axis temporal assertions, 46-digit/`10^90` day math, two `SIGKILL` restarts, `49` concurrent reads during atomic import) & **`9 / 9`** Chromium UI checkpoints,
  - **`90`** independent Reviewer histories + **`300`** random temporal seeds + **`1,920`** exhaustive planner legality/slot-fill enumerations,
  - **`58,089`-event (`4,527` late scans, `53,674,618` bytes)** portable restore in **`2.9481 s`** (same image) / **`5.7402 s`** (cross-key `2 vCPU / 3 GiB`, `9.680 s` CPU, `10.122 ms` quota throttling) plus **`4.3217 s`** authentic Stage 3 migration, rejecting prefix/suffix/outcome tampering with atomic `422`,
  - **`8,870` legal upgrades at `1,000` slots in `77.7 ms`** and **`64.152%` 7-seed aggregate loss reduction** (`1,602,237,211 -> 574,362,747`, zero invariant mismatches across `9,307` unexecuted upgrades and `1,226` late scans; max ordinary request latency `104.235 ms` over `51,894` calls).

---

## 4. Token & Cost Breakdown (`usage.json`)

Computed directly from the isolated `$CODEX_HOME` rollout logs via `python -m harness usage`:

| Model | Seats | Sessions | Uncached Input | Cache Read Input | Output Tokens |
| :--- | :--- | :---: | ---: | ---: | ---: |
| `gpt-6.2-sol` | `Coordinator`, `Verifier` | `2` | `1,975,739` | `445,185,073` | `428,737` |
| `gpt-6.2-astra` | `Implementer`, `Reviewer` | `7` | `2,368,340` | `254,054,185` | `572,836` |
| **Total** | **All 4 Seats** | **`9`** | **`4,344,079`** | **`699,239,258`** | **`1,001,573`** |

- **Prompt Cache Efficiency**: `99.38%` (`699,239,258` cached / `703,583,337` total input tokens)
- **Harness Computed List Cost**: **`$196.24` USD** (`model_flags: ""`)
