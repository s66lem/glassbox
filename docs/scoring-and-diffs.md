# Privacy Scoring & Version Diffs

## Privacy Score Rubric

Eligible reports receive a `0–100` score and letter grade (`A` 90–100, `B` 75–89, `C` 55–74, `D` 35–54, `F` 0–34) computed in [src/classifier/disclosure.rs](../src/classifier/disclosure.rs):

| Condition | Effect on score |
| --- | --- |
| Baseline | Starts at `100`. |
| Disclosed risk categories | Bounded deductions per category: `UserIdentity` (`28–40`), `DeviceFingerprint` (`18–24`), `SessionTracking` (`10–14`), `UsageBehavior` (`8–14`), `EnvironmentContext` (`4–7`). |
| Contacted domains & request volume | Telemetry servers (`8` each, cap `20`), other external servers (`3` each, cap `9`), and `inspected_requests > 5` (cap `6`). Domain counts cover hosts in records classified as inspected (which can include loopback destinations or upstream failures). |
| TLS-blocked hosts (`tlsBlockedHosts`) | Deducts `12`, caps at `<= 69`, and marks provisional (`*`). |
| Partial / degraded capture (`health: degraded`, truncated records, or interrupted `CONNECT`) | Deducts `8`, caps at `<= 79`, and marks provisional (`*`). Applied after TLS-blocked capping, so triggering both caps the score at `<= 61`. |
| Failed run, or `inspected_requests == 0` with truncation, interrupted `CONNECT`, TLS blocking, or `degraded` health | **Score withheld:** `normalSummary.privacyScore` is omitted from JSON and `normalSummary.privacyGrade` is `"—"`. |

### Notes & Edge Cases

- `normalSummary.scoreBreakdown` lists nominal deductions before caps and `0..=100` clamping, so listed values may not sum literally to the final score when capped or clamped.
- A profile with an empty `scenarios` array starts with `ok` scenario health (though truncation or interrupted `CONNECT` records can still degrade the report) and can score `100` with zero observations.

## Output Views

Views vary by output surface:

- **Live GUI (`glassbox-gui`, `glassbox ui`):** Instant **Plain / Technical** toggle, live request/failure preview during audits, and a decoded request inspector.
- **Static HTML site (`site/`):** **Normal / Technical** toggle on every page (persisted via `localStorage`, which may not carry across pages when opened over `file://`); technical tables include field samples and Shannon entropy.
- **Markdown diff cards (`data/diffs/`):** Fixed sections covering verdict, plain-English headline, highlights, and volume — plus a privacy score line for conclusive diffs when both scores exist, and domain/field sections when additions or removals occur.

Plain/Normal reports group findings into four buckets (**Personal Info**, **Your Computer & Hardware**, **Tracking IDs**, and **What You Did**), plus a fifth **Blocked Connections** bucket when TLS-blocked hosts are recorded.

## Version Diff Gating

Diffs are computed in [src/diff/engine.rs](../src/diff/engine.rs):

- Diff verdicts are `inconclusive` unless both snapshots have `health: "ok"` and identical sets of scenario names (names only — not arguments, fixtures, or platform).
- Structural deltas (domains, endpoints, fields, volume) are still computed on `inconclusive` diffs, while `scoreDelta` is omitted from JSON and score delta badges/lines are hidden in UI, site, and Markdown output.
