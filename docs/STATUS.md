# STATUS — product decision

**Decided:** 2026-11-09
**Branch:** `splunkth/th7-autonomous-hunt`
**Scope:** what this repository is for, and therefore what the roadmap optimizes.

---

## Decision

**SplunkTH is the product. The generic agent harness is infrastructure it runs on.**

The repository is not being built as a general-purpose coding harness with a Splunk
specialization bolted on. It is a threat-hunting and detection-engineering product whose
agent loop, tool runtime, context assembly, permissions and session state exist to serve
hunts. Work is prioritized by what makes a hunt, a detection or a program reading more
trustworthy — not by what makes the harness more complete as a harness.

As a consequence, [`design/GOALS.md`](../design/GOALS.md) is **superseded as the product
goals**. It describes a general coding-agent harness for C/C++, Windows kernel/driver,
Linux kernel/eBPF and reverse-engineering work — a product this repository does not
contain. Its G1–G9 criteria and its "product tham chiếu" framing are historical input,
not the current target.

`design/GOALS.md` itself is deliberately left unedited. `design/` is a historical record
and this repository does not rewrite its history; this file is the dated banner that
marks it superseded, and it is the file to read instead.

---

## Why this is the decision

The evidence in the repository points one way:

- **What is actually implemented and tested is threat hunting.** The autonomous hunt
  controller, the detection pipeline (inert IR → compile → validate → backtest →
  proposal → human decision), the hunt program layer (backlog · gap register · metrics ·
  report), the estate profiler, and the Splunk MCP evidence adapter are the bulk of
  `src/` and the test suite. Nothing in the repository implements the C/C++,
  kernel/driver or reverse-engineering workflow that `design/GOALS.md` is written for.
- **The milestones are SplunkTH milestones.** TH6C, TH7A–TH7D, DET-01, PEAK-01 and
  PEAK-02 are hunting and detection capabilities. The frozen pipeline, the seven-day
  query contract and the human decision boundary are all domain commitments.
- **The stated limits are SplunkTH limits.** The README's verified/unverified ledger is
  about Splunk wire surfaces and Knowledge-plane reconciliation, not about harness
  features. The limiting resource is live Splunk / NotebookLM access.
- **The naming is already the decision.** The package, the README, the CLI and every
  document call the product SplunkTH.

Continuing to treat the harness as a co-equal product would spend the roadmap on
capabilities no SplunkTH user has asked for, while the product's real gaps — live
verification and detection quality — stay open.

---

## What changes

1. **Threat hunting is the roadmap's subject.** New work is judged by whether it improves
   one of: evidence trustworthiness, detection validity, the program's readings, or the
   human decision boundary.
2. **The harness goals become constraints, not priorities.** G3 (context transparency),
   G4 (token control), G5 (explicit permissions), G6 (resume) and G7 (compaction) still
   matter where a hunting feature depends on them — a long hunt that overflows context is
   a failed hunt. They are not pursued for their own sake, and they do not outrank a
   hunting gap.
3. **`design/GOALS.md` is not re-baselined.** It stays as the record of the original
   premise. If a future decision changes the product direction, it gets its own dated
   entry here rather than an edit to the historical document.

---

## What does not change

This decision is about direction, not about relaxing the product's commitments. These
remain in force regardless of priority:

- **No publishing, deployment or scheduling** of detections. A proposal reaches a human
  and stops there; `DetectionStatus` never becomes `validated`.
- **The model never supplies SPL.** Searches are built deterministically from validated
  identifiers.
- **The QueryGuard time contract** — a seven-day ceiling and absolute windows — is not
  widened to make a hunt or a baseline fit.
- **Offline tests, zero runtime dependencies, no credentials.** Every claim in the test
  suite must be reproducible without a network.
- **Honest verification status.** Three of the seven Splunk wire surfaces have touched a
  real BOTSv1 estate; the NotebookLM knowledge adapter and the DeepSeek provider have
  never called a real service. That stays stated in the README until it changes.

---

## What this means for the next work

Ordered by product value, not by layer completeness:

1. **Live verification (LIVE-01 / LIVE-02).** The adapters exist and are offline-tested
   but unverified against real services. This is the largest gap between "tested" and
   "trustworthy", and it cannot be closed in an environment without Splunk and
   NotebookLM.
2. **Detection quality.** Continuing the DET-01 line: the open questions recorded in
   `docs/DET-01-LIMITATIONS.md` are about whether a proposed rule is good, not whether
   the pipeline runs.
3. **Program readings.** PEAK-01/PEAK-02 now have CLI entry points (`--program`,
   `--baseline`). What remains is using them against real hunts, not adding more layers.
4. **Harness capabilities only as dependencies.** Pick up G3/G4/G6/G7 when, and only
   when, a hunting workflow is blocked by their absence.

See [`docs/BACKLOG.md`](BACKLOG.md) for the item-level record and
[`docs/IMPLEMENTATION.md`](IMPLEMENTATION.md) for what runs today.

---

## When to revisit

Revisit this decision if any of the following becomes true:

- the product is expected to serve coding work as a first-class use case;
- live verification closes and the remaining constraint becomes harness capability;
- a second product is split out of this repository.

Until then, this file is the current statement of what SplunkTH is for.
