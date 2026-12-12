# 0001 — Agent governance: skills, glossary, ADRs

- **Status:** Proposed
- **Date:** 2026-12-12
- **Deciders:** maintainer
- **Touches:** `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `GLOSSARY.md`,
  `.agents/skills/`, `.claude/skills` (symlink), `docs/adr/`, `.gitignore`
- **INTERFACE_CHANGE_REQUEST:** none — no frozen document changes

## Context

Changes to Fondaco are increasingly written with coding agents. The boundary's
guarantees (fail closed, deterministic decisions, tamper-evident audit) were
enforced by convention in `CLAUDE.md` and by review. Agents need the same rules
in a form they load automatically, a single vocabulary to reason with, and a
written record of decisions they must not reopen silently.

## Decision

1. Four agent skills under `.agents/skills/`: `grill-with-docs` (interrogation
   before new constructs/rules/audit changes), `domain-modeling` (automatic
   glossary and fail-closed stress test), `tdd` (Red-Green-Refactor with
   hostile-input, tampering and PostgreSQL concurrency tests),
   `adversarial-security-audit` (attacker pass before merge). Claude Code
   discovers them through the `.claude/skills` symlink.
2. `GLOSSARY.md` is the ubiquitous language. It restates the frozen documents,
   documents what the code does where they are silent, and marks every
   unformalized rule `[DA DEFINIRE CON /grill-with-docs]`.
3. `AGENTS.md` binds every agent: no fail-open paths, no non-deterministic
   dependencies in decisions, full suite plus adversarial audit before a core
   change is done.
4. ADRs live in `docs/adr/`, which is excepted from the `docs/` gitignore rule.
5. The repository layout in `CLAUDE.md` gains `.agents/`, `.claude/` and
   `docs/adr/`; nothing else changes in the fixed layout.

## Alternatives rejected

- ADRs in `design/`: that directory holds human-owned interfaces; mixing
  agent-written proposals into it blurs what is frozen.
- ADRs in `DECISIONS.md` only: a one-line table cannot hold the interrogation
  record.
- Copying the skills into `.claude/skills/` instead of linking: two copies drift.

## Consequences

- No behaviour of the boundary changes. No dependency is added.
- The glossary records open semantic questions found while writing it (see its
  `[DA DEFINIRE CON /grill-with-docs]` markers); each needs its own ADR before
  any code changes.
- On a checkout without symlink support (Windows without developer mode),
  `.claude/skills` is a plain file; the skills remain readable in
  `.agents/skills/`.

## Tests

None: documentation only. CI (`ruff`, `pytest`) must stay green.
