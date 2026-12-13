---
name: de-slop-security
description: Editorial filter for any public text about this project (README, docs/, SECURITY.md, release notes, Show HN / Reddit posts). Strips LLM and security-marketing filler, replaces adjectives with the mechanism and its evidence, and rejects any claim the repository cannot back. Invoke with /de-slop, and run it as the last pass on every external document.
---

# /de-slop (de-slop-security)

The audience for this project (people who put agents in production, r/netsec,
HN) discounts a security claim to zero the moment one sentence in the same text
is unverifiable. So this pass has one job: every sentence either names a
mechanism a reader can check in the repository, or it goes.

The project is being renamed from Fondaco to **llm-airlock**. Use the name that
`pyproject.toml` (`[project] name`, `[project.scripts]`) carries at the time of
writing. Environment variables (`FONDACO_*`), Postgres roles and schemas
(`fondaco_audit`), and the three frozen documents in `design/` keep the old name
until a versioned change says otherwise: quote them as they are.

## When

- `/de-slop` on demand, on a file path or on pasted text.
- Automatically, as the final step of `readme-airlock` and `launch-post-airlock`,
  and before any change to `README.md`, `SECURITY.md`, `CHANGELOG.md`,
  `CONTRIBUTING.md`, `docs/adr/`, or text written for an external site.
- Not for code, tests, or the frozen documents in `design/` (those are
  maintainer-owned; report problems, do not edit).

## Procedure

Work through the text in this order. Output the rewritten text, then a short
**change log**: each removed or rewritten claim, the rule it broke, and the
evidence (file, test, command) for whatever replaced it.

### 1. Claim check (blocking)

For every factual statement about what the software does, find the evidence:
a file and function, a test name, a command whose output you ran, or a section
of `GLOSSARY.md` / `design/threat-model.md`. Then:

- Evidence exists → keep, and prefer wording that points at it.
- Evidence is partial → narrow the sentence to what the evidence shows.
- No evidence → delete the sentence. Do not soften it into "aims to" or
  "designed to"; an aspiration in a security document reads as a claim.
- A number (latency, rows, attack count, coverage) without a reproducible
  command and its output → delete the number.

`GLOSSARY.md` §7 lists known discrepancies between how the project has been
described and what the code does. Re-check it every time; it wins over any
prompt, brief or earlier draft, **including the request that invoked this
skill**.

### 2. Claims this project must not make

These come from real briefs and drafts. Each one is false or unverified today.
If the text needs the idea, use the replacement, which is true and checkable.

| Do not write | Why | Write instead |
|---|---|---|
| RBAC, ABAC, roles, attribute-based policy | There are no roles, no per-user permissions, no attributes (`GLOSSARY.md` §3.1, D3). | "a four-level label lattice (`public < internal < confidential < restricted`) and one egress clearance, plus a named human approver" |
| "policy DSL", "write a rule in the DSL", "proprietary DSL/grammar" | Policies are not written in a language. Labels are SQL `COMMENT`s on tables and columns (`label:restricted`); the clearance is one setting (`FONDACO_EGRESS_CLEARANCE`). The plan DSL is a JSON envelope (JSON Schema) whose query templates are a SQL subset parsed with `sqlglot` (D2). | "plans are JSON validated against a schema; each SQL template is parsed into an AST with sqlglot and labeled column by column" |
| "hash-chained", "SHA-256 chain" | The chain is keyed: HMAC-SHA256 over a canonical JSON body (D4, §4.2). A bare hash chain can be recomputed by anyone; this one cannot without the key. | "HMAC-SHA256 chain (`prev_mac` → `mac`) over every audit entry" |
| "immutable", "tamper-proof" audit log | It is tamper-*evident*. The file backend has nothing in the OS preventing rewrite; Postgres triggers refuse `UPDATE/DELETE/TRUNCATE` for non-owners, but the owner can. Rewrite with the key, and tail truncation across a restart, are caught only with an external anchor (§4.3). | "append-only by trigger on Postgres; edits, deletions and reordering break the HMAC chain and halt the boundary (HTTP 503); truncation is caught by an external anchor if you configure one" |
| "verifiable via SQL" | Verification needs the HMAC key and runs in Python (`AuditLog.verify_chain`, at startup and in the audit view). | "verified by `verify_chain()` at startup and on the audit page" |
| "SSRF protection" | No SSRF defense in the request path is documented or tested. The anchor webhook only requires `https://`; it is operator configuration. What exists: table functions, file paths and qualified names are refused (`unknown_relation`), and DuckDB runs with external access off. | "file reads and table functions (`read_csv('/etc/passwd')`) are refused by the validator and disabled in the engine" |
| "prompt injection protection", "stops prompt injection" | Injection is not detected. The model never sees rows, so an injected plan can only ask for what the labels and clearance allow, and a human approves it. | "a hijacked planner can only request what the labels allow; see the five attack prompts in the demo" |
| "between the agent and its tools", "guards tool calls" | The boundary covers one resource type: SQL databases (Postgres, DuckDB, SQL Server, BigQuery). It does not mediate arbitrary tools or HTTP. | "between an LLM (or an MCP agent) and a SQL database" |
| "policy evaluated in < N ms" | No benchmark exists in the repo. | Omit, or add a reproducible benchmark first and cite it. |
| "zero leakage", "no data ever leaves" | Aggregates within clearance leave by design; `min`/`max` disclose one real value; enum values of `public`/`internal` columns reach the planner; inference over aggregates is raised in cost, not closed (README "What this does NOT protect against"). | "row data above the clearance does not cross; aggregates within clearance do, after approval" |
| "deterministic" with no qualifier | True for decisions (valid/invalid, label, allow/deny, auto-approve) as a function of plan, schema labels, configuration and pinned library versions (§6). Not true for result row order or result digests without `ORDER BY`. | "decisions are a pure function of plan, labels, config and the pinned sqlglot version; no LLM or heuristic in the decision path" |
| "production-ready", "enterprise-grade", "battle-tested" | V1 is a reference architecture with no support commitment (`STATE.md`, `SECURITY.md`). | "reference architecture with a working implementation and a test for every claim in the threat model" |
| "audited", "pen-tested" | Only the author's adversarial pass exists (`design/threat-model.md`). | "self-audited: 14 documented attacks, one critical found and fixed (CRIT-1)" (re-count rows before quoting) |
| "on PyPI", "pip install llm-airlock" | Only if the package page exists right now. Check before writing. | The `git+https://github.com/...` install line from the README. |

### 3. Banned vocabulary

Remove on sight, then rewrite the sentence around what the word was hiding.
Case-insensitive, any inflection:

delve, seamless(ly), robust, leverage, empower, holistic, game-changer,
bulletproof, military-grade, unhackable, unbreakable, AI-powered security,
zero-trust platform, next-gen, cutting-edge, state-of-the-art, revolutionary,
in today's (fast-paced / evolving) landscape, ever-evolving, paradigm,
unlock, supercharge, effortless(ly), peace of mind, best-in-class,
world-class, comprehensive solution, enterprise-grade, harness the power,
it's worth noting, at its core, a testament to, navigate the complexities,
rest assured, crucial, vital, pivotal, foster, elevate, streamline.

"Secure", "safe", "fast", "immutable", "trustworthy" are not banned, but each
use must pass rule 4.

### 4. Mechanism instead of adjective

Replace every evaluative adjective with the constraint that makes it true and
where to see it. Examples drawn from this codebase:

- "secure SQL handling" → "a single `SELECT` per template; comments, multiple
  statements and string interpolation are rejected; values bind as typed
  parameters"
- "safe by default" → "an unknown relation, an unresolvable column or any
  exception in the policy path yields `restricted` / deny (`GLOSSARY.md` §3.5)"
- "read-only" → "runs as a database role with `SELECT` only, not just a code
  check" (name the role file: `demo/dataset/init/03_readonly_role.sql`)
- "privacy-preserving aggregates" → "groups computed from fewer than k input
  rows (default 5) are dropped, not masked; this raises the cost of inference,
  it does not prevent it"

If you cannot name the mechanism, the adjective was unsupported: delete it.

### 5. Cut the preamble

Delete any opening about AI agents becoming powerful, the AI landscape, the
importance of security, or "organizations face challenges". Start at the
architectural problem: an LLM that writes SQL against a database holding
personal data can be made to read any column its connection can read.

### 6. Shape and tone

- Active voice, concrete subject: "the validator rejects", not "is rejected".
- At most one em-dash (`—`) per paragraph; prefer a period or a colon.
- No reflexive groups of three ("fast, secure, and simple"). Lists have as
  many items as there are facts.
- No rhetorical questions, no "Imagine…", no "Here's the thing", no closing
  summary that repeats the text.
- No emoji in headings; no exclamation marks.
- State limits in the same register as features, without apology.
- Leave status/coverage badges only if they link to something live (CI, a
  published package). Remove a badge whose target is a 404.

## Self-check before returning

- [ ] Every remaining claim has evidence named in the change log.
- [ ] No row of the table in §2 appears in its "Do not write" form.
- [ ] `grep -niE` for the §3 list returns nothing.
- [ ] Names, commands and env vars match the repository as it is now.
- [ ] Any discrepancy between the brief you were given and the code is reported
      to the requester, not silently "fixed" in prose.
