# Architecture Decision Records

One file per decision that changes, or narrows, what the boundary does or how it
is built. ADRs are produced by the `/grill-with-docs` skill
(`.agents/skills/grill-with-docs/SKILL.md`) before code is written.

- Name: `NNNN-short-title.md`, numbered after the highest existing record.
- Start from [`0000-template.md`](0000-template.md).
- Status: `Proposed` → `Accepted` (by the maintainer) → optionally
  `Superseded by NNNN`. An accepted ADR is never edited in substance; a new ADR
  supersedes it.
- ADRs do not replace the versioned change procedure of the three frozen
  interfaces in `design/`: a change to one of them is an
  `INTERFACE_CHANGE_REQUEST` in `STATE.md` first, and the ADR links to it.
- One-line decisions that need no interrogation stay in `DECISIONS.md`.

The rest of `docs/` is gitignored (private audits and notes); only this
directory is published.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-agent-governance.md) | Agent governance: skills, glossary, ADRs | Proposed |
