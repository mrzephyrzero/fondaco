# NNNN — <short title>

- **Status:** Proposed | Accepted | Superseded by NNNN
- **Date:** YYYY-MM-DD
- **Deciders:** <maintainer>
- **Touches:** <files / frozen documents / threat-model rows>
- **INTERFACE_CHANGE_REQUEST:** <link to the STATE.md entry, or "none">

## Context

What is being proposed and why, stated in `GLOSSARY.md` terms. Candidate terms
that the glossary does not yet define are listed here.

## Interrogation (from /grill-with-docs, Stage 2)

| # | Question | Answer | Confirmed by |
|---|---|---|---|
| 1 | Exact syntax | | |
| 2 | Exact semantics, including the output label | | |
| 3 | NULL / empty / missing / unknown / duplicate / case-variant input | | |
| 4 | Composition with CTE, subquery, set operation, join, aggregate, present | | |
| 5 | Precedence and associativity; parse in every supported dialect | | |
| 6 | Outcome when the boundary cannot decide (reason code) | | |
| 7 | Reason codes emitted | | |
| 8 | Can it lower a label, widen egress, skip approval, budget or audit? | | |
| 9 | Non-deterministic inputs | | |
| 10 | Effect on sealed audit content and on verifying old entries | | |
| 11 | Threat-model rows touched; new attack | | |
| 12 | Test(s) that prove the refusal | | |

## Decision

The rule, stated precisely enough to be tested.

## Alternatives rejected

## Consequences

Security, determinism, compatibility, documentation (`GLOSSARY.md` sections
changed, `[DA DEFINIRE CON /grill-with-docs]` markers removed or added).

## Tests

The tests, by file and name, that land with the implementation.
