# Fondaco — project conventions for Claude Code

**Fondaco** is a data boundary for AI over enterprise data. Tagline: *"Data stays home. Plans cross."* V1 is a reference architecture with a working implementation, not a maintained product. **V1 scope is frozen**; anything outside it goes to `ROADMAP.md`, never into code.

## Session start (every session)

Read ONLY: this file, `STATE.md`, `AGENTS.md`, `GLOSSARY.md`, and the design doc(s) relevant to the work at hand. Do not re-read the whole repo.

## Operating rules (not optional)

1. **One phase = one or more fresh sessions.** Never carry a session across phases.
2. **`STATE.md` is the single source of progress truth.** At the end of every work block: update it (current phase, last completed checkpoint, open questions, next action), commit, stop. A new session must be able to resume from `STATE.md` alone.
3. **Checkpoints are gates.** A phase is complete only when every checkpoint item passes. If one cannot pass, write the blocker in `STATE.md` and stop — never widen scope to work around it.
4. **The three frozen interfaces may not be modified by Claude Code**: `design/plan-dsl.md`, `design/label-model.md`, `design/adapter-contract.md`. If implementation reveals a flaw, file it in `STATE.md` under `INTERFACE_CHANGE_REQUEST` and stop. Only the human approves interface changes — versioned, never silently edited.
5. **Boundary code is security code.** Everything under `/boundary`: parametrized queries only, fail closed on every error path, no dynamic eval, LLM input treated as hostile. Written expecting attack (adversarial review in Phase 7).
6. **No new dependencies without justification.** Every package gets one line of rationale in `DECISIONS.md`. Prefer stdlib.
7. **Tests accompany code in the same session** — Phase 7 is adversarial testing, not first testing.
8. **Commit style:** small commits, imperative messages, phase-prefixed (`P3: add plan executor happy path`).
9. **`AGENTS.md` binds Claude Code too.** In particular: no fail-open fallback on any error path or configuration value, and no non-deterministic or heuristic dependency (clock, randomness, network, LLM, row or iteration order, ML classifiers) in validation, labeling, policy, approval or audit sealing/verification. These rules add to rules 4–6; they never relax them.
10. **Mandatory skills** (`.agents/skills/`, loaded by Claude Code through `.claude/skills/`): `/grill-with-docs` before any new DSL/SQL construct, allowed function, label/policy/guard/approval rule or audit-log change; `domain-modeling` whenever the DSL grammar, policy model or audit record is touched; `tdd` for every change to the core; `/adversarial-security-audit` before any merge to `main`. For public text: `/de-slop` as the last pass on any README, doc, release note or post; `readme-airlock` when creating or restructuring `README.md`; `launch-post-airlock` for Show HN / Reddit drafts (see `AGENTS.md` §3).
11. **A core feature is closed only when** the entire test suite passes with the PostgreSQL integration tests enabled (plus `ruff check .` and `ruff format --check .`) **and** `/adversarial-security-audit` has run on the final commit with no open `crit`/`high` finding. See `AGENTS.md` §4.
12. **Use the terms of `GLOSSARY.md`.** A rule marked `[DA DEFINIRE CON /grill-with-docs]` there is not formalized: do not rely on it or implement it before its ADR exists in `docs/adr/`.

## Context hygiene

New phase → new session. Mid-phase resume → read `STATE.md` first. Never paste whole files where a path reference suffices. If output quality degrades: stop, update `STATE.md`, restart the session. Design docs are read-only context; code is working context; conversation history is disposable.

## Conventions

- Python 3.12, FastAPI, PostgreSQL, Docker Compose (`docker compose up` is the entire install story). Frontend: Jinja + htmx, no SPA, no build chain.
- Lint: `ruff check .` · Format: `ruff format` · Tests: `pytest` — CI runs lint + tests on every push.
- **The layout below is fixed. Do not add top-level directories.**
- All artifacts in English (public-facing repo).
- License: Apache-2.0. Every source file carries an SPDX header (`# SPDX-License-Identifier: Apache-2.0` + copyright line); see `LICENSE` and `NOTICE`.

## Repository layout (fixed)

```
/design/                  # Interfaces — human-owned
  plan-dsl.md             # Plan DSL specification v1 (FROZEN)
  label-model.md          # Data classification & propagation model v1 (FROZEN)
  adapter-contract.md     # Adapter interface v0 (FROZEN)
  threat-model.md         # Adversarial pass: 14 attacks and their outcomes
  prior-art.md            # Positioning against existing work
/boundary/                # Security-critical core (small, reviewed)
  validator.py            # Plan validation against DSL schema + structural rules
  policy.py               # Label/egress policy engine
  guards.py               # Cardinality threshold, per-session query budget
  audit.py                # Append-only audit log
/planner/
  client.py               # LLM client (schema+question in, plan out)
  demo.py                 # Deterministic fixture planner, no LLM
  prompts/                # Versioned prompt templates
/executor/
  runner.py               # Executes validated plans, deterministic
  adapters/
    contract.py           # Types the adapter contract is written against
    postgres.py           # First adapter
/api/
  main.py                 # FastAPI app: ask → plan → approve → execute
  ui/                     # Approval + audit views (Jinja + htmx)
/demo/
  dataset/                # Synthetic warehouse-flavored dataset + loader
  scenarios.md            # 10 scripted demo questions
/tests/
  unit/  integration/  adversarial/
/docs/adr/                # Architecture decision records (the rest of /docs is gitignored)
/.agents/skills/          # Agent skills: grill-with-docs, domain-modeling, tdd, adversarial-security-audit
/.claude/skills           # Symlink to ../.agents/skills (Claude Code discovery)
CLAUDE.md  AGENTS.md  GLOSSARY.md  STATE.md  DECISIONS.md  ROADMAP.md  SECURITY.md  README.md
CONTRIBUTING.md  LICENSE  NOTICE  Dockerfile  docker-compose.yml  docker-compose.demo.yml
```

**Published vs local.** Everything above is published. The artifacts that served
the *construction* of the project rather than a reader of it stay on disk and are
gitignored: `IMPLEMENTATION_PLAN.md` (the build plan, spent), `STATE.local.md`
(the session journal), `LAUNCH_DRAFTS.md`. The published `STATE.md` is the
`INTERFACE_CHANGE_REQUEST` register and a status statement — nothing else. When
an operating rule below says to write something in `STATE.md`, that means the
local journal, except for interface change requests, which are public.
