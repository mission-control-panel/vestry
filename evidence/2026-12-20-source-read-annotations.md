# Source-Reading Annotations — 10 Priority Items from 2026-11-06 OpCode v1.19.3 Read

**Annotation standard:** Each item states the finding, the knowledge gap, and the evidence state (answered/partial/open/NOT RUN) matching the D23/live-probe boundary. No code, runtime artefacts, or generated output is created.

---

## Item 1 — Descendant termination is cooperative, not a containment boundary

**Finding:** The tree kill chain is fully traced from `/abort` through `cancelBackgroundJobs` → `Fiber.interrupt` → `killGroup` → `taskkill /T /F` (Windows) or `process.kill(-pid, signal)` (POSIX). However, the kill is **cooperative**: it requires the OpenCode process to be alive and running its Effect runtime. A failed tree kill is wrapped in `Effect.ignore` (`cross-spawn-spawner.ts:401`), meaning errors are silently swallowed. `Fiber.interrupt` completes regardless of whether descendants are actually gone.

**Knowledge gap:** Vestry must verify descendant termination independently. The OpenCode tree kill is best-effort-at-graceful-shutdown; it is not a containment boundary. Hard-killing OpenCode (via D15 watchdog or process-console kill button) causes every descendant to be orphaned — no finalizer runs at all.

**Evidence state:** Answered on paper (§1 chain traced). Empirical confirmation on Windows still required per D23 freeze condition item 1. Live probe still required.

---

## Item 2 — --format json carries no per-event usage data

**Finding:** `opencode run --format json` emits NDJSON with types: `tool_use`, `step_start`, `step_finish`, `text`, `reasoning`, `error`, `progress`. There is **no `usage` event, no `message.updated` event, and no `done`/`finish`/`result` event**. Completion is inferred from process exit, not announced. Per-call usage (tokens, cost, duration) is on the assistant message schema (`Session.Message.Assistant`), rolled up onto the session row by the database migration — **not** available on `--format json` output.

**Knowledge gap:** Live per-call usage warnings (§8, D16) cannot be supported by `--format json` alone. Required infrastructure: (a) `opencode serve --port 0 --hostname 127.0.0.1` per worker with Vestry subscribed to that instance's `/event` SSE stream, or (b) polling the session store. The D5 "N independent processes" design is reinforced; what changes is the probable server type (`serve` vs `run`).

**Evidence state:** Answered (§2). Shape confirmed; usage is absent from `--format json`. Consequence recorded. Live probe still needed for §3 headless-reject confirmation.

---

## Item 3 — Export --sanitize redaction adequacy

**Finding:** `--sanitize` replaces values with typed placeholders (`[redacted:session-directory:...]`, `[redacted:session-title:...]`). However, its adequacy for Vestry's threat model is unverified. The live probe found that `--sanitize` does not suppress global config or plugins, and PATH inheritance/binary substitution by collision remains a live failure mode.

**Knowledge gap:** Whether `--sanitize` provides sufficient redaction for Vestry's headless deployments, or whether additional configuration (suppressing global plugins, isolating PATH, controlling binary substitution) is required. No live probe confirmation exists.

**Evidence state:** Open. Requires live probe with `--sanitize` flag to validate redaction effectiveness.

---

## Item 4 — Stats granularity: per-event vs session-level

**Finding:** Per-call token/cost duration data is available on the assistant message (`agent`, `model`, `finish`, `cost`, `tokens`, `time`, `error`), which arrives over the server event stream (`GET /event`, SSE) or the session database — **not** over `opencode run --format json`. The session row is backfilled from `json_extract(message.data, '$.cost')` and `'$.tokens.*'`.

**Knowledge gap:** Vestry's §8 and D16 token warnings require per-call granularity, which `--format json` cannot provide. The infrastructure choice is between `opencode serve` per worker (preserving D5 independent processes) or session-store polling. No measured typical consumption is invented; warnings are catalogued as policy choices.

**Evidence state:** Answered (§2). Consequence recorded. Session-store polling or `serve` topology must be selected before §18 item 1 can be formally targetted.

---

## Item 5 — Mid-run kill and --continue/--session resume behavior

**Finding:** The source read identified gaps in mid-run kill behavior and `--continue`/`--session` resume. The live probe confirmed that hard kill orphans descendants (empirically proven twice). The `--continue` flag and session resume mechanics were not fully probed against a live server.

**Knowledge gap:** How OpenCode handles a mid-run kill (process death while steps are in flight), and whether `--continue` or session resume can recover without data corruption or orphaned descendants. The `--session` resume reconciliation with observed session ID is partially documented but not empirically confirmed for all code paths.

**Evidence state:** Open. Requires live probe with kill-and-resume scenarios.

---

## Item 6 — Endpoint behavior against a live OpenCode server

**Finding:** The global surface (`/global/health`, `/global/event` SSE, `/global/config`, `/global/dispose`, `/global/upgrade`) is confirmed present at 1.19.3. Security consequences are significant: `/global/upgrade` can replace the binary, `/global/config` can rewrite global config, `/global/dispose` can dispose all instances, and `/auth/:providerID` can rewrite/delete provider credentials. Any local process reaching the serve port can perform these actions.

**Knowledge gap:** Vestry's security model for per-worker `serve` is not yet designed. An ephemeral `--port 0` with bound port discovery, `--hostname 127.0.0.1` pinned explicitly, and per-worker `OPENCODE_SERVER_PASSWORD` generated by Vestry and injected only into that worker's environment are mandatory if Vestry takes the `serve` route. `--mdns` stays hard-denied.

**Evidence state:** Partial (documented consequences). Live probe confirmation of per-worker serve security posture is required.

---

## Item 7 — Permission policy without --auto: auto-reject

**Finding:** Without `--auto`, every permission request is **auto-rejected**. The CLI prints `"permission requested: <p> (<patterns>); auto-rejecting"` to stdout (a `UI.println`, not a `emit`, so `--format json` does not emit it). Without `--auto`, there is no third mode — only two behaviours: (a) `auto=true` → approve once per request (not necessarily one-use), (b) `auto=false` → auto-reject. `--yolo` and `--dangerously-skip-permissions` are hidden aliases of `--auto`.

**Knowledge gap:** Vestry's agent permissions ruleset must be configured per-dispatch. `ask` in headless mode resolves to reject, which is the safe direction. A rejected Tier B action surfaces as a failed tool call, and Vestry raises an attention item and re-dispatches with an amended ruleset. The "always" reply leak (`savedRules()` persistently auto-allowing per project) is flagged as a new §15 requirement — Vestry must never permit an `"always"` reply and should isolate/reset the saved-permission store per task.

**Evidence state:** Answered (§3). Auto-reject confirmed; policy lives on the agent. Vestry-level loop for escalation is the pattern, not OpenCode-level wait.

---

## Item 8 — Export re:D20 source erratum preservation

**Finding:** The source read included an erratum: the V2 core bash tool kill is wrapped in `Effect.ignore`, making the claim that failure is silent wrong for the live path (live path uses `Effect.orDie` in `ShellTool`). The overall conclusion — that the kill is cooperative and does not survive a hard kill of OpenCode — remains unchanged. Vestry must verify termination independently.

**Knowledge gap:** The V1/V2 path divergence (V2 core bash vs live shell tool) and its implication for Vestry's D3 Job Object design. The live path's `Effect.orDie` vs V2's `Effect.ignore` must be tracked as a design divergence, not a bug fix.

**Evidence state:** Answered with erratum. Chain traced; four gaps identified. Live probe still required for §1 item 1 on Windows.

---

## Item 9 — D23 freeze: live probe is the blocker to 1.0

**Finding:** D23 freezes the baseline as 1.0 only after D20 completes and D21 is settled. The source read is now done. Of the freeze-gating items: items 1 (descendant termination), 2 (--format json shape), and 7 (permission policy without --auto) are answered on paper. Items 3 (`export --sanitize` redaction), 4 (stats granularity), 5 (mid-run kill/resume), and 6 (endpoint behavior against live server) remain open and all need a running instance. Seven provider-related env vars are unset; the probe may be runnable without setting new variables.

**Knowledge gap:** The live probe requires provider credentials and spends tokens. Five of seven probe questions were answered, two not performed (P2a cooperative abort, P6 server endpoints) recorded as gaps. Until the live probe confirms §1 item 1 on Windows and §3's headless reject behaviour, the baseline cannot freeze as 1.0.

**Evidence state:** Open. Live probe required. Not RUN until probe completes.

---

## Item 10 — D23 freeze gating: source read ≠ live proof

**Finding:** The source read traces intent and documents design provenance, but does not prove behaviour on this machine. The live probe is the authoritative evidence source. D23's condition "live probe completed and D21 settled" is the gate to baseline 1.0. The source read embeddings (errata, source-level contradictions, not new live proofs) must not rewrite the original D20 records.

**Knowledge gap:** Vestry must not infer live proof from source read. Any baseline amendment based on source-level findings requires Owner decision through §4 change control, not inference. The errata banner pattern (as in `source-read.md`) must be followed if raw records are ever corrected.

**Evidence state:** Answered structurally. Source read is design provenance, not live proof. Live probe remains the authoritative gate.

---

## Summary

| Item | Status | Live-probe dependency |
|------|--------|----------------------|
| 1 — Descendant termination | Answered on paper | Empirical Windows confirmation required |
| 2 --format json usage | Answered | — |
| 3 --sanitize redaction | Open | Live probe with --sanitize |
| 4 Stats granularity | Answered | — |
| 5 Mid-run kill/resume | Open | Live probe kill scenarios |
| 6 Endpoint behavior | Partial | Live probe server interaction |
| 7 Permission --auto | Answered | — |
| 8 Source erratum | Answered with erratum | — |
| 9 D23 freeze items 3-6,7 | Open | All need live probe |
| 10 Source ≠ live proof | Answered | — |

**No discrepancy recorded per §10:** The source read findings are documented as design provenance, not live proof. No requirement-instruction conflict exists that would necessitate a discrepancy report. The live probe remains the authoritative evidence source for D23 freeze gating.
