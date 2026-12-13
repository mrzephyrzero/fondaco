---
name: launch-post-airlock
description: Drafts launch, release or feedback-request posts for Show HN, r/netsec, r/selfhosted or r/LocalLLaMA about llm-airlock (formerly Fondaco). Interviews the author first, grounds every claim in the repository, ends with /de-slop. Never posts anything itself.
---

# launch-post-airlock

These communities read the first comment more closely than the README and
check claims against the code within the hour. A post works if a skeptical
reader can verify each technical statement and finds the weaknesses stated
before they find them.

The agent drafts. **It never submits, schedules or cross-posts**; the author
publishes by hand.

## Step 1. Interview the author (blocking)

Before drafting, ask these four questions in one message, verbatim, and wait
for answers. Do not fill the answers in yourself; the point is to get facts
that are not in the repository.

1. What concrete incident, near miss or design review made you build this?
   (What did the agent or model do, on what data?)
2. What is the worst trade-off of the current design that you would defend
   anyway? (For example: k=5 drops legitimate small groups; views are
   unusable; any approver approves anything.)
3. Where does it break today if you put it under real load or real data?
   (Budget per process, file audit backend without a lock, one sqlglot
   function behind both label checks, untested scale.)
4. What exactly do you want from readers: which part of the threat model
   should they attack, and how should they report (issue, private advisory)?

If the author skips one, leave that part out of the post rather than guess.

## Step 2. Collect facts

Same source order as `readme-airlock` step 1 (GLOSSARY §3, §4, §6, §7;
threat model; `pyproject.toml`; current README). Additionally check, now:

- Is the repository public, is there a release tag, is the package on PyPI?
  The post links only to what exists.
- Is private vulnerability reporting enabled (`SECURITY.md` names it as the
  channel)? If not, tell the author before the post goes out.
- Does the install line in the post work from a clean environment? Run it, or
  say you could not.

## Step 3. Platform rules

### Show HN

- **Title:** under 80 characters, no adjectives, says what it does. Pattern:
  `Show HN: llm-airlock – <mechanism> for <scope>`. Example that is true
  today: `Show HN: llm-airlock – LLM plans SQL on a labeled schema, never sees rows`.
  Do not use "policy engine", "RBAC", "hash-chained" (it is HMAC-chained) or
  "agents" in a sense wider than SQL access.
- **Link:** the GitHub repository.
- **Author's first comment** (plain text, no headings, no bullet-point wall,
  roughly 250–400 words), in this order:
  1. The practical problem, from interview answer 1.
  2. Why deterministic code instead of a guard model: the model sees labels,
     never rows; the decision is `label(plan) ≤ clearance`, computed from a
     sqlglot AST; a human approves what crosses.
  3. The audit log: HMAC-SHA256 chain, Postgres table with append-only
     triggers, what is detected and what needs an external anchor.
  4. What is missing or weak, from interview answers 2 and 3, plus the
     residual risks in README "What this does NOT protect against".
  5. The specific feedback asked for (answer 4): which attacks to try, where
     to report.

### Reddit (r/netsec, r/selfhosted, r/LocalLLaMA)

- Tone: a developer sharing one component of their own setup. First person,
  past tense for what was built, no "we're excited".
- Include one real snippet copied from the repository: a column label
  (`COMMENT ON COLUMN … IS 'label:restricted'`) and/or a plan `query` step from
  `design/plan-dsl.md`, with the decision it gets. No invented syntax.
- Per subreddit:
  - **r/netsec:** lead with the threat model and the attacks tested; link
    `design/threat-model.md`; ask for bypasses. Check the subreddit's current
    self-promotion rules before suggesting the post.
  - **r/selfhosted:** lead with `docker compose up`, what runs locally, which
    ports bind where (`127.0.0.1`), that the demo needs no API key and that
    Ollama works as planner.
  - **r/LocalLLaMA:** lead with the planner: which local models were tried
    and what happened (only if the author says so), what the model sees
    (schema with labels, enum codes for low-label columns) and what it never
    sees.
- No call to action beyond "feedback welcome / try to break it". No links to
  newsletters, waitlists, pricing or socials.

## Step 4. Close

1. Run `/de-slop` (`de-slop-security`) on every draft. Its claim check applies
   to the author's interview answers too: if an answer states a fact about
   the code that the code contradicts, flag it to the author instead of
   publishing it.
2. Return: the drafts, the de-slop change log, and a checklist of what the
   author must verify or do before posting (repo public, links live,
   reporting channel on, install line run).
