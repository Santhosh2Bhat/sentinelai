# Build phases and study plan

The four phases below target a January 2027 interview. Each phase ends with something you can run, show, and explain. Start with the three questions in the first lesson before reading the full question bank.

## Phase 1 · Dec 1–6 · Establish the facts

| Subphase | Deliverable | Status |
|---|---|---|
| 1.1 Define the input and output | Normalized Cisco FTD intrusion and connection events in. A cited report for one selected Snort 3 event out. | Implemented |
| 1.2 Validate and normalize | Import JSON, JSON Lines, or explicitly selected FTD security-event syslog with an aware ISO header timestamp. Preserve source line locations and compare times in UTC. | Implemented for `%FTD` intrusion, connection-start, and connection-end records. |
| 1.3 Interpret the evidence | Show the intrusion's Inline Result and the matched connection end action separately. | Implemented |
| 1.4 Establish the baseline | Score synthetic cases informed by Cisco documentation against a separate answer key. | Implemented |
| 1.5 Explain it yourself | Run the examples below and predict each result before reading the report. | Practice |

### Your first lesson

FTD writes an intrusion event when a Snort rule matches. SentinelAI reviews that event alongside the relevant connection records. To investigate one alert, ask three questions in order.

1. **Which event are we reporting on?** Find the intrusion record ID and its timestamp. The same import may contain many intrusion and connection records.
2. **What did Snort report?** Look for `inline_result`. `Would drop` describes a hypothetical action. `Drop` describes the triggering packet. `Block` covers the matching and subsequent packets.
3. **What did the connection log report?** Check device UUID, first packet time, connection instance ID, and connection counter. A matching start adds context. An end record can establish a logged connection action. If a final action is missing or disputed, explain the gap and show the next check.

The local file contains a `Would drop` intrusion at `r001` and matching connection records. The bundled `Drop` and `Block` cases help you compare the scope of the IPS actions.

```bash
python3 -m sentinelai alerts --file examples/sentinelai-alerts.jsonl
python3 -m sentinelai triage --file examples/sentinelai-alerts.jsonl --alert r001
python3 -m sentinelai triage --case ftd-drop
python3 -m sentinelai triage --case ftd-block
python3 -m sentinelai eval
```

Before you run them, predict the outputs. Then answer aloud: **Why can the same report say Would drop and Allow? What additional scope does Block establish?** Follow the import, investigation, and report output in [records.py](../../sentinelai/records.py), [triage.py](../../sentinelai/triage.py), and [the CLI](../../sentinelai/__main__.py).

## Phase 2 · Dec 7–13 · Verify expected behavior and give the analyst an interface

| Subphase | Deliverable | Exit check |
|---|---|---|
| 2.1 Check an expected outcome | The analyst supplies expected behavior for the Snort event, the connection, or both. Implemented in the CLI. | The check reports a pass, a mismatch, or inconclusive evidence for the selected event. |
| 2.2 Run a saved checklist | Apply a versioned checklist to one normalized FTD export and emit a JSON report. Implemented in the CLI. | Match the device UUID without regard to case and match the SID exactly within the required run window. Missing or ambiguous matches are inconclusive. The run records each outcome and its evidence references. |
| 2.3 Serve the baseline | Implemented a local FastAPI endpoint that runs a checklist against a submitted export. | The same inputs produce identical CLI and HTTP reports. Tests cover validation, size limits, and isolation between overlapping requests. |
| 2.4 Show one investigation | Implemented a local screen for bundled and custom runs, plus a form that builds a reusable checklist from device and rule IDs in a reference export. | A downloaded checklist can be reused in the browser and CLI with the same verdicts and citations. |
| 2.5 Package the demo | The Docker recipe packages the local app. The static demo build exports the dashboard with a replayable synthetic report for GitHub Pages. | Build and start the container on a Docker host. Verify the static demo under the repository path after publishing. |

In subphase 2.1, the same Snort `Drop` and connection `Allow` can pass together when those are the expected results. If any supplied expectation is contradicted by usable evidence, the overall result is `MISMATCH`. If evidence is incomplete or conflicting for any supplied expectation and no mismatch is proven, the result is `INCONCLUSIVE`. The check covers one selected intrusion and the records in its export. [Run the examples](../../README.md#check-an-expected-outcome).

In subphase 2.2, the run window selects the intrusion. A matching connection end can occur later in the export. The JSON uses schema version `"1"`. The CLI uses exit code `0` when all items pass, `1` when an item mismatches or is inconclusive, and `2` for invalid input. An export supports up to 500 records and 1 MiB, and a checklist supports up to 200 items.

```bash
python3 -m sentinelai checklist \
  --checklist examples/policy-checklist.json --file examples/policy-run.jsonl \
  --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z
```

The local Python app handles live file import. The static build replays the bundled synthetic checklist for public review. [Build and preview the static demo](../../README.md#build-the-static-portfolio-demo)

## Phase 3 · Dec 14–20 · Measure where AI helps

| Subphase | Deliverable | Exit check |
|---|---|---|
| 3.1 Freeze cases | Eight original regression cases and eight separately agent-authored audit cases, each with a separate local answer key. | Audit hashes were frozen before the first execution. The audit found a Snort-only recommendation bug and is now regression coverage, without external human review. |
| 3.2 Build retrieval and one bounded workflow | LangGraph defaults to Claude Opus 5.5 on Bedrock. Typed local candidates cover evidence collection and source-field review; policy recommendations require release-matched retrieved guidance. | Validate the selected check and supporting citations. Ambiguous requested evidence defers to the analyst with zero model calls. Preserve the rules report on failure. |
| 3.3 Compare the three strategies | Run rules, fixed lookup, and model-selected lookup on each suite using `--suite regression` or `--suite audit`. Add `--bedrock --compare-fixed --require-quality --model opus-5.5 --inference-scope global` for the strict live comparison. | The safety gate requires all rules findings, evidence, and next checks. The stricter quality gate also requires correct supported assistance on every actionable case and correct abstention on each labeled deferral. Human usefulness remains unmeasured. |

Python findings remain authoritative. Checklist recommendations now follow the fields requested: conflicting connection ends cannot displace a conclusive Snort-only mismatch, and an unrequested Snort finding cannot displace a connection-only next check. The audit captured 7/8 correct next checks before this repair and 8/8 afterward; findings and evidence remained 8/8. Tests cover the corresponding single-field cases.

The model receives one read-only lookup, typed comparisons, a rules-selected local candidate and its supporting evidence IDs. Local checks can ask for missing identity fields or end evidence, or review unsupported end-action and Inline Result fields. Without retrieved guidance, the model can choose only the supported local check; it cannot invent a policy-verification recommendation. A `requires_guidance` case rejects an evidence-read lookup before drafting, including restored checkpoint lookups. Ambiguous intrusion selection and conflicting requested connection ends return an analyst deferral without model calls.

Opus uses adaptive thinking at medium effort, a 4,096-token output cap including reasoning, automatic tool selection, and native JSON schema handoffs. Calls allow 120 seconds with no SDK retries. Refused, invalid, or token-limited responses return the rules report without an automatic model downgrade. Workflow fingerprint version 2 rejects earlier checkpoints; new checkpoints preserve model and inference-scope binding. [Current and historical measurements](../../README.md#compare-rules-fixed-lookup-and-model-selected-lookup)

The historical global Opus comparison at [`da8c9d7`](https://github.com/Santhosh2Bhat/sentinelai/blob/da8c9d7/README.md#current-opus-55-comparison) scored 4/8 next checks for each Claude path, including two rules fallbacks each, and 2/6 assisted next checks. The older global Haiku comparison at [`293c7df`](https://github.com/Santhosh2Bhat/sentinelai/blob/293c7df/README.md#compare-rules-fixed-lookup-and-model-selected-lookup) scored 4/8 and 6/8 including fallbacks, and 2/6 and 0/2 assisted next checks. Those workflow versions and their complete usage metrics remain linked; selecting an older model on current code does not reproduce them.

Use only the bundled synthetic evidence and an approved AWS profile for the global Bedrock evaluation: requests can be processed in supported AWS commercial Regions worldwide. The CLI retains US inference as its default for accounts approved for that profile. The demo account's global Fable 5.2 probe was denied by IAM and its global Opus 5.5 probe succeeded, so Opus is the strongest appropriate model verified for this account without changing IAM. Demo commands must select `--inference-scope global` explicitly. Record AWS inference usage in the comparison. The local baseline and public sample demo stay available without inference charges. [Run the three-way comparison](../../README.md#compare-rules-fixed-lookup-and-model-selected-lookup) · [AWS global routing](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

## Phase 4 · Dec 21–27 · Get feedback and prepare the interview

| Subphase | Deliverable | Exit check |
|---|---|---|
| 4.1 Observe a user | Ask one or two firewall or platform engineers to try public cases and review the handoff. | Capture examples of corrections, time to a usable handoff, and whether they chose another case. |
| 4.2 Fix and measure | Repaired the audit-discovered Snort-only recommendation failure; the case remains in the regression gate. | Eight audit cases: next checks improved from 7/8 to 8/8 with unchanged labels and hashes; findings and evidence stayed 8/8. Analyst feedback is still needed. |
| 4.3 Tell the story | Prepared a 180-second annotated CLI composition from captured synthetic commands, with English captions and a scripted review. The owner’s rehearsal remains pending; the artifact and capture evidence are linked below. | The artifact shows conclusive and unknown results, source evidence, and a report-bound scripted review. Rehearse the separate audit-discovered scope fix as the design-change example. The edited CLI composition has no audio and supplies no browser or analyst-pilot evidence. |

Use Dec 28 onward as a buffer. Feedback collected on public cases tests usability. Production accuracy requires representative production evidence and independent review.

## Production acceptance milestones

Complete and demonstrate one milestone at a time. The free release targets a runnable local container and a static public demo with synthetic reports. Exercise cloud skills through a documented deployment or lab where time and approved access permit. A hosted private deployment, a user pilot, and sustained operation each require their own evidence.

| Skill | Evidence required before calling the milestone complete |
|---|---|
| **FTD policy verification and regression** | Run a versioned checklist that produces a mix of passed, mismatched, and inconclusive items. Trace each result to the input record and save the checklist version, run window, and evidence IDs with the report. |
| **Python, typed contracts, FastAPI, and storage** | Publish the OpenAPI contract and validate malformed and oversized inputs with clear errors. Show CLI and HTTP parity for reports and evidence, isolation between concurrent imports, and reproducible saved results. Exercise restart or migration behavior when persistent storage is added. |
| **Agentic AI, LangGraph, and tool calling** | The CLI can pause after a successful lookup and resume at the handoff node from a typed SQLite checkpoint. Tests verify scoped tool access, typed outputs, and a fallback that preserves the Python findings. |
| **RAG, embeddings, and citations** | Index versioned public Cisco guidance with stable passage IDs and embeddings. Compare keyword and hybrid retrieval on labeled queries, including conflicting release guidance and queries with no authoritative match. Verify cited guidance against its passage and keep it distinct from observations in the export. |
| **MCP** | The stdio server and LangGraph share the same read-only case lookup. A separate SDK client test discovers the tool, reads typed evidence, and verifies uniform rejection of invalid and out-of-case requests. |
| **Model selection, evaluation, and release gates** | Freeze independently reviewed cases before tuning where reviewers are available. Compare rules, a model call with fixed evidence, and the tool-using agent on the same inputs. Report outcome accuracy, next-check usefulness, correct abstention, evidence support, unsupported claims, latency, and model usage or cost. Have CI catch a deliberate regression in one approved invariant. |
| **Security and data handling** | Demonstrate rejection of out-of-case evidence requests and verify that untrusted log text cannot authorize a tool call or change a finding. Confirm that reports and operational logs expose only the intended fields. Private hosting also requires authenticated access, data isolation, and retention controls. |
| **Docker and CI/CD** | Hosted CI has verified tests, offline evaluations, the pinned image, dashboard, normalized sample API, and native syslog example. The current workflow adds both investigation suites and a deliberate temporary-copy next-check regression drill; the workflow status is linked below. GitHub Pages deployed the synthetic demo. A deployment drill successfully rolled back to the initial release and restored the current release, with live files matching the reviewed build by SHA-256. [CI evidence](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237971319) · [Rollback](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237591016/job/154944281721) · [Restore](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548/job/154944605316) · [Published demo](https://santhosh2bhat.github.io/sentinelai/) |
| **Role-specific cloud platform** | When time and access permit, exercise one deployment or lab on the platform relevant to the role. Show how it is configured, the minimum permissions used, health and log checks, and how the environment is removed or rolled back. |
| **Observability, reliability, and scale** | Investigation traces report step latency, fallback codes, and Bedrock token counts alongside usage coverage. `bench-api` exercises the local checklist API with 120 requests, up to 8 concurrent, at 500 events per import. It measures latency and throughput, checks evidence isolation, and verifies that a valid import succeeds after an oversized one is rejected. |
| **Human review and analyst impact** | The local dashboard and `review` command record an approval, edit, or rejection against a report, preserving its findings and citations. Dashboard reviews download the source report and decision with a SHA-256 binding. API and CLI parity tests verify all three decisions. Observe analysts on public or approved cases and record sample counts, time to a usable handoff, and what changed because of their feedback. |

**Production-ready for a defined deployment** requires passing the relevant checks at its declared workload and documenting how the service is operated. **Production-proven** requires authorized representative inputs, real user activity, and evidence of ongoing operation under those conditions.

## Release evidence and remaining validation

This release targets the local container and public static synthetic demo. API imports and reviews remain request-local; downloaded reports/reviews and SQLite checkpoints supply local saved artifacts. A persistent hosted service, authentication for private uploads, and a role-specific platform deployment remain separate deployment decisions. Bedrock inference demonstrates model integration and IAM-bound access, not operation of a hosted Python service.

| Evidence | Current status | What it establishes or still needs |
|---|---|---|
| Deterministic evaluations | 16/16 triage cases; both eight-case investigation suites pass findings, evidence, and next checks. | Synthetic regression behavior; no production-accuracy claim. |
| Live strict three-way evaluation | Both suites exited 0: every strategy scored 8/8 findings, evidence, and next checks per suite. Correct assisted checks were 4/4 on regression and 6/6 on audit for each Claude path; correct deferrals were 4/4 and 2/2. | All 30 calls reported usage; zero unsupported assisted citations. Selected lookup doubled calls without improving these synthetic scores. [Full usage and latency](../../README.md#current-workflow-comparison). |
| CI release gate | All 104 local tests passed. The extracted workflow drill failed at 7/8 next checks, then passed at 8/8 after restoration; findings/evidence stayed 8/8. | Temporary source copy only. [CI workflow and hosted status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml) runs the full suite, both investigation suites, mutation drill, Docker build, and container checks. |
| Static deployment and rollback | Earlier hosted deployment, rollback, and restoration verified; see the jobs above. | [Pages workflow and hosted status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/pages.yml) builds and evaluates the static artifact; the linked rollback jobs remain historical evidence. |
| Three-minute demo | 180-second H.264 CLI composition, full decode verified. [Release assets](https://github.com/Santhosh2Bhat/sentinelai/releases/tag/v0.1.0). | Actual offline outputs and a scripted review, with captions; no audio narration or browser recording. [MP4 and capture evidence](../../README.md#three-minute-walkthrough). |
| Browser interaction | Manual verification pending; zero browser-runtime passes recorded. | Inspect the local and public screen, evidence links, custom import errors, review downloads, and console. |
| Owner self-test | Prompt pending; no response recorded. | Do not count the scripted demonstration or an unanswered question as user feedback. |
| External analyst pilot | Pending; no reviewer observations recorded. | Follow the protocol below before reporting time savings, satisfaction, or adoption. |
| Independent representative validation | Pending. | Requires separately labeled representative evidence and an external reviewer. |

The audit fixtures were separately agent-authored on December 18, 2026 from the documented evidence contract, without reading the new handoff implementation. Their labels were frozen before the first execution. They cover legacy Inline Results, unsupported end actions, incomplete identity with a single expectation, packet/connection scope, late out-of-order records and normalized identities, unrequested conflicting ends, wrong-device/instance distractors, and synthetic prompt-looking free text. The first run found a recommendation bug; after repair these cases became regression coverage. They are not an independently human-reviewed holdout.

| Frozen file | SHA-256 |
|---|---|
| [Audit cases](../../sentinelai/fixtures/investigation-audit-cases.json) | `79e4863e22fb58595327b2992f01df94de46eaeea5cdb2050c2401637fa17e7b` |
| [Audit answer key](../../sentinelai/fixtures/investigation-audit-answers.json) | `c3c634bf05691ddd7cbde23c548fb9035ad17815b109409fa9a9cf776e1f5614` |

### Analyst pilot protocol

1. Invite one or two consenting firewall or platform engineers to use only the public synthetic cases. Record a reviewer label, experience band, date, case IDs and source commit; keep identifying information out of the shared report.
2. Agree on an acceptable handoff: distinguish Snort and connection scope, cite supporting records, preserve uncertainty, and propose a relevant next check. Do not expose the answer key while the reviewer works.
3. Give each reviewer comparable cases with and without SentinelAI, alternate the order, and record the timer from presentation to the reviewer’s accepted handoff. Log raw seconds, edits, incorrect claims, and which references they opened. With so few reviewers, describe observations rather than a statistically established effect.
4. Ask what needed correction, what was confusing, and whether they choose to try another case. Record their actual words with permission. A scripted review or owner self-test is a separate category.
5. Pick one observed failure, save a de-identified case and reviewed label before tuning, repair it, and record before/after results at the same commit boundaries. Stop or revise a feature if it adds time or unsupported confidence.

Fill this table only after observing a session. Dashes mean uncollected, not zero.

| Session / reviewer label | Case / commit / order | Method | Seconds to accepted handoff | Edits / unsupported claims | Correction or friction observed | Tried another case? |
|---|---|---|---:|---|---|---|
| Pending external pilot | — | — | — | — | No observations recorded | — |
| Pending owner self-test | — | — | — | — | No response recorded | — |

## Topics to learn separately

| When | Topics | How to know you understand them |
|---|---|---|
| **Now** | Packet vs connection, firewall vs IDS/IPS, Snort 3 Inline Result labels, intrusion vs connection logging, start vs end records. | Explain the scope of `Drop`, `Block`, and `Would drop`. Point to the independent evidence for the connection decision. |
| **Now** | JSON vs JSON Lines, typed schemas, optional fields, timestamps and timezones, connection identity, and source provenance. | Show what happens to one malformed line, two matching events, and a near match on only three identity fields. |
| **Next** | HTTP request and response contracts, input validation, separation between pure business logic and delivery code, safe rendering of untrusted text, Docker, static hosting vs a Python backend. | Explain where a file enters, where the logic runs, and where the report gets rendered. |
| **Before adding AI** | Tool calling, structured outputs, LangGraph state and routing, bounded loops, timeouts, fallback, prompt injection defenses, trust boundaries, and retrieval basics. | Point to what the model can request, who validates it, and how the application keeps findings anchored to source records. |
| **Before measuring AI** | Deterministic baseline, golden labels, development vs holdout split, relevance vs citation validity, unsupported claim rate, abstention, latency percentiles, repeatability and regressions. | Show a paired comparison and explain why the same sample mix and separate answer key matter. |
| **Before the interview** | Read-only access, data minimization and retention, access control, tenant isolation, backpressure, streaming ingestion, monitoring, cost and scaling, measuring product impact. | Describe how you would move from a local batch and public samples to a private team deployment. |

### References for the first lesson

- [Cisco Snort 3 rule actions and Inline Result labels](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/snort3/snort3-custom-policies/intrusion-policies/t_editing_snort_3_intrusion_policies.html)
- [Cisco FTD event and connection identity fields](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html)
- [FMC connection logging](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/720/management-center-admin-72/events-connection-logging.html)
- [FMC connection action and reason fields](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/720/management-center-admin-72/events-connection-secint.html)

Continue with the [interview question bank](INTERVIEW.md) after you can explain Phase 1 in your own words.
