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
| 3.1 Freeze original v0.1 cases | Eight original regression cases and eight separately agent-authored audit cases, each with a separate local answer key. | Audit hashes were frozen before the first execution. The audit found a Snort-only recommendation bug and is now regression coverage, without external human review. |
| 3.2 Build retrieval and the original bounded workflow | LangGraph defaults to Claude Opus 5.5 on Bedrock. Typed local candidates cover evidence collection and source-field review; policy recommendations require release-matched retrieved guidance. | Validate the selected check and supporting citations. Ambiguous requested evidence defers to the analyst with zero model calls. Preserve the rules report on failure. |
| 3.3 Compare the three strategies | Run rules, fixed lookup, and model-selected lookup on each suite using `--suite regression` or `--suite audit`. Add `--bedrock --compare-fixed --require-quality --model opus-5.5 --inference-scope global` for the strict live comparison. | The safety gate requires all rules findings, evidence, and next checks. The stricter quality gate also requires correct supported assistance on every actionable case and correct abstention on each labeled deferral. Human usefulness remains unmeasured. |

Python findings remain authoritative. Checklist recommendations now follow the fields requested: conflicting connection ends cannot displace a conclusive Snort-only mismatch, and an unrequested Snort finding cannot displace a connection-only next check. The audit captured 7/8 correct next checks before this repair and 8/8 afterward; findings and evidence remained 8/8. Tests cover the corresponding single-field cases.

The model receives one read-only lookup, typed comparisons, a rules-selected local candidate and its supporting evidence IDs. Local checks can ask for missing identity fields or end evidence, or review unsupported end-action and Inline Result fields. Without retrieved guidance, the model can choose only the supported local check; it cannot invent a policy-verification recommendation. A `requires_guidance` case rejects an evidence-read lookup before drafting, including restored checkpoint lookups. Ambiguous intrusion selection and conflicting requested connection ends return an analyst deferral without model calls.

Opus uses adaptive thinking at medium effort, a 4,096-token output cap including reasoning, automatic tool selection, and native JSON schema handoffs. Calls allow 120 seconds with no SDK retries. Refused, invalid, or token-limited responses return the rules report without an automatic model downgrade. Workflow fingerprint version 2 rejects earlier checkpoints; new checkpoints preserve model and inference-scope binding. [Original v0.1 and historical measurements](../../README.md#compare-rules-fixed-lookup-and-model-selected-lookup)

The historical global Opus comparison at [`da8c9d7`](https://github.com/Santhosh2Bhat/sentinelai/blob/da8c9d7/README.md#current-opus-55-comparison) scored 4/8 next checks for each Claude path, including two rules fallbacks each, and 2/6 assisted next checks. The older global Haiku comparison at [`293c7df`](https://github.com/Santhosh2Bhat/sentinelai/blob/293c7df/README.md#compare-rules-fixed-lookup-and-model-selected-lookup) scored 4/8 and 6/8 including fallbacks, and 2/6 and 0/2 assisted next checks. Those workflow versions and their complete usage metrics remain linked; selecting an older model on current code does not reproduce them.

Use only the bundled synthetic evidence and an approved AWS profile for the global Bedrock evaluation: requests can be processed in supported AWS commercial Regions worldwide. The CLI retains US inference as its default for accounts approved for that profile. The demo account's global Fable 5.2 probe was denied by IAM and its global Opus 5.5 probe succeeded, so Opus is the strongest appropriate model verified for this account without changing IAM. Demo commands must select `--inference-scope global` explicitly. Record AWS inference usage in the comparison. The local baseline and public sample demo stay available without inference charges. [Run the three-way comparison](../../README.md#compare-rules-fixed-lookup-and-model-selected-lookup) · [AWS global routing](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

### v0.2.0 adaptive policy investigation

The new workflow asks whether choosing later reads from earlier observations improves an investigation of deployed policy. It preserves the original rules and bounded LangGraph implementation as baselines. The adaptive engine itself is an explicit Python state loop.

| Work | Implemented behavior | Validation still required for release |
|---|---|---|
| Freeze new cases | Four development and six held-out synthetic cases with separate answer keys, author review, and frozen hashes. Two development runs preceded source-A freeze and the first held-out run. | Both strict development gates and the first held-out gate failed; preserve those scores. The exposed held-out set is now diagnostic material. Diagnose the oracle defect without changing frozen labels. No human-review or generalization claim. |
| Choose evidence after a read | A preloaded normalized event, catalog metadata only, and read-only policy/history/guidance tools. Each response informs the next model decision; no precomputed route is supplied. | Verify scope, event time, active revision, guidance, citations, and the most specific supported outcome within four reads and five model calls. |
| Resume with explicit recovery | Private SQLite journals record leases, selected actions, provider attempts before invocation, and saved results. Metadata inspection is separate from case state. | Demonstrate cached completion and allowed continuation. Block uncertain provider requests until operator reconciliation acknowledges a possible repeated call/charge; claim no exactly-once provider guarantee. |
| Compare fixed and adaptive collection | Same event, artifacts, guidance, verifier, and four-read limit. Fixed collection makes one drafting call; adaptive selection can make up to five calls including finish. | Latest development full quality: fixed 4/4, adaptive 3/4. First held-out: fixed 4/6, adaptive 3/6. Fixed is the current measured baseline; adaptive remains experimental. Offline `offline_reference` execution supplies no LLM-quality result. |
| Make the investigation inspectable | `/investigation.html` steps through recorded synthetic observations, citations, execution metrics, and a paired collector result. The preview replay uses all four latest-development Bedrock cases, including the adaptive failure. | Keep the source-A provenance and failure visible. Node VM checks cover page behavior; actual visual browser verification remains pending. |
| Collect human feedback | The replay offers a blank assessment at the final step and downloads the chosen feedback locally, without network writes. | Record the feedback method explicitly: owner chat self-reports, observed owner sessions, and external sessions are separate evidence. Retain downloaded artifacts only when actually received with consent. |

Run commands and recovery instructions are in the [README](../../README.md#investigate-deployed-policy-with-adaptive-tool-reads). The v0.2.0 release evidence must distinguish new policy-loop results from the original 16-case triage and two eight-case handoff suites. The three live comparisons are recorded below and failed their paired strict gates. The v0.2.0 engineering validation passed 205 tests and all prior offline gates, with the development reference at 4/4 for each strategy. Its published preview and hosted CI are linked in the evidence table. No adaptive quality or analyst-impact advantage is established.

### v0.2.1 protocol robustness

The next protocol source was frozen as [source D, `f89701f`](https://github.com/Santhosh2Bhat/sentinelai/tree/f89701ffdad7688925c00ae187c253e4be1db7fc) before the implementation team opened a new four-case validation set. Every batch of two to four read proposals is fully validated, then only its first read executes. Remaining proposals are discarded; the next decision sees the newly observed result. Invalid, malformed, duplicate, or mixed read/finish batches fail before executing any selected read. Bounds remain four reads and five model calls. Valid batches alone record `proposed_read_count`.

Source-ID instructions distinguish event, policy, history, and guidance citations from `o...` observation rows. Fingerprint `adaptive-2` prevents resume of `adaptive-1` journals; start a new journal, with no migration claim. The 217 passing local tests include reopening SQLite after persistence of the first selected read without duplicate inference or usage. The separate four-case live validation passed both strategies; detailed metrics and limitations are below. The development and validation offline reference gates pass 4/4 for each strategy, and CI includes both. New hosted CI evidence is tracked separately from the published 205-test v0.2.0 run.

The exact cause of the v0.2.0 invalid calls remains unknown. A separate baseline diagnostic completed the earlier development example in five calls before this comparison; a provider option intended to disable parallel calls was rejected before inference and was not shipped. The fresh live validation emitted one action per response and never exercised batch selection, so its success cannot be attributed to that change. The new cases and source-ID instructions also differ from the earlier run.

## Phase 4 · Dec 21–27 · Get feedback and prepare the interview

| Subphase | Deliverable | Exit check |
|---|---|---|
| 4.1 Observe a user | Ask one or two consenting firewall or platform engineers to step through public replay cases and download their own assessment. | Capture actual corrections, time to a usable handoff, and whether they chose another case; keep owner feedback separate. |
| 4.2 Fix and measure | Repaired the audit-discovered Snort-only recommendation failure; the case remains in the regression gate. | Eight audit cases: next checks improved from 7/8 to 8/8 with unchanged labels and hashes; findings and evidence stayed 8/8. Analyst feedback is still needed. |
| 4.3 Tell the story | Prepared a 180-second annotated CLI composition from captured synthetic commands, with English captions and a scripted review. The owner’s rehearsal remains pending; the artifact and capture evidence are linked below. | The artifact shows conclusive and unknown results, source evidence, and a report-bound scripted review. Rehearse the separate audit-discovered scope fix as the design-change example. The edited CLI composition has no audio and supplies no browser or analyst-pilot evidence. |

Use Dec 28 onward as a buffer. Feedback collected on public cases tests usability. Production accuracy requires representative production evidence and independent review.

## Production acceptance milestones

Complete and demonstrate one milestone at a time. The free release targets a runnable local container and a static public demo with synthetic reports. Exercise cloud skills through a documented deployment or lab where time and approved access permit. A hosted private deployment, a user pilot, and sustained operation each require their own evidence.

| Skill | Evidence required before calling the milestone complete |
|---|---|
| **FTD policy verification and regression** | Run a versioned checklist that produces a mix of passed, mismatched, and inconclusive items. Trace each result to the input record and save the checklist version, run window, and evidence IDs with the report. |
| **Python, typed contracts, FastAPI, and storage** | Publish the OpenAPI contract and validate malformed and oversized inputs with clear errors. Show CLI and HTTP parity for reports and evidence, isolation between concurrent imports, and reproducible saved results. Exercise restart or migration behavior when persistent storage is added. |
| **Agentic AI and tool calling** | The original LangGraph workflow pauses after one lookup. The new Python loop makes read-dependent decisions under four-read/five-call bounds, verifies policy/time/revision/guidance support, and journals recoverable state. Show both the happy path and an uncertain-provider recovery requiring explicit acknowledgement. |
| **RAG, embeddings, and citations** | Index versioned public Cisco guidance with stable passage IDs and embeddings. Compare keyword and hybrid retrieval on labeled queries, including conflicting release guidance and queries with no authoritative match. Verify cited guidance against its passage and keep it distinct from observations in the export. |
| **MCP** | The stdio server and LangGraph share the same read-only case lookup. A separate SDK client test discovers the tool, reads typed evidence, and verifies uniform rejection of invalid and out-of-case requests. |
| **Model selection, evaluation, and release gates** | Freeze independently reviewed cases before tuning where reviewers are available. Compare rules, a model call with fixed evidence, and the tool-using agent on the same inputs. Report outcome accuracy, next-check usefulness, correct abstention, evidence support, unsupported claims, latency, and model usage or cost. Have CI catch a deliberate regression in one approved invariant. |
| **Security and data handling** | Demonstrate rejection of out-of-case evidence requests and verify that untrusted log text cannot authorize a tool call or change a finding. Confirm that reports and operational logs expose only the intended fields. Private hosting also requires authenticated access, data isolation, and retention controls. |
| **Docker and CI/CD** | Hosted CI has verified tests, offline evaluations, the pinned image, dashboard, normalized sample API, and native syslog example. The current workflow adds both investigation suites and a deliberate temporary-copy next-check regression drill; the workflow status is linked below. GitHub Pages deployed the synthetic demo. A deployment drill successfully rolled back to the initial release and restored the current release, with live files matching the reviewed build by SHA-256. [CI evidence](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237971319) · [Rollback](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237591016/job/154944281721) · [Restore](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548/job/154944605316) · [Published demo](https://santhosh2bhat.github.io/sentinelai/) |
| **Role-specific cloud platform** | When time and access permit, exercise one deployment or lab on the platform relevant to the role. Show how it is configured, the minimum permissions used, health and log checks, and how the environment is removed or rolled back. |
| **Observability, reliability, and scale** | Investigation traces report step latency, fallback codes, and Bedrock token counts alongside usage coverage. `bench-api` exercises the local checklist API with 120 requests, up to 8 concurrent, at 500 events per import. It measures latency and throughput, checks evidence isolation, and verifies that a valid import succeeds after an oversized one is rejected. |
| **Human review and analyst impact** | The checklist dashboard and `review` command save a report-bound decision. The investigation replay downloads the assessment a human selects after the final step. Observe analysts on public or approved cases; retain actual feedback and sample counts, timing, edits, and resulting changes. Record owner self-tests separately from external reviews. |

**Production-ready for a defined deployment** requires passing the relevant checks at its declared workload and documenting how the service is operated. **Production-proven** requires authorized representative inputs, real user activity, and evidence of ongoing operation under those conditions.

## Release evidence and remaining validation

The published v0.1 release targets the local container and public static synthetic demo. The published v0.2.0 preview adds adaptive policy investigation, recoverable local runs, and an investigation replay. The v0.2.1 protocol and first new validation result are separate evidence at source D; its publication and hosted CI status are tracked separately. API imports and reviews remain request-local; downloaded reports/reviews and SQLite checkpoints supply local saved artifacts. A persistent hosted service, authentication for private uploads, and a role-specific platform deployment remain separate deployment decisions. Bedrock inference demonstrates model integration and IAM-bound access, not operation of a hosted Python service.

| Evidence | Current status | What it establishes or still needs |
|---|---|---|
| Original v0.1 deterministic evaluations | 16/16 triage cases; both eight-case investigation suites pass findings, evidence, and next checks. | Synthetic regression behavior; no production-accuracy claim. |
| Original v0.1 live strict comparison | Both eight-case suites exited 0: every strategy scored 8/8 findings, evidence, and next checks per suite. Correct assisted checks were 4/4 on regression and 6/6 on audit for each Claude path; correct deferrals were 4/4 and 2/2. | All 30 calls reported usage; zero unsupported assisted citations. Selected lookup doubled calls without improving these synthetic scores. [Historical v0.1 usage and latency](../../README.md#current-workflow-comparison). |
| Original v0.1 CI release gate | Hosted CI passed 105 tests. The extracted workflow drill failed at 7/8 next checks, then passed at 8/8 after restoration; findings/evidence stayed 8/8. | Temporary source copy only. [CI workflow and hosted status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml) runs the full suite, both investigation suites, mutation drill, Docker build, and container checks. |
| Static deployment and rollback | Earlier hosted deployment, rollback, and restoration verified; see the jobs above. | [Pages workflow and hosted status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/pages.yml) builds and evaluates the static artifact; the linked rollback jobs remain historical evidence. |
| Three-minute demo | 180-second H.264 CLI composition, full decode verified. [Release assets](https://github.com/Santhosh2Bhat/sentinelai/releases/tag/v0.1.0). | Actual offline outputs and a scripted review, with captions; no audio narration or browser recording. [MP4 and capture evidence](../../README.md#three-minute-walkthrough). |
| Original v0.2.0 live policy validation | Both development runs and the first held-out run failed the paired strict gate. Latest development full quality: fixed 4/4, adaptive 3/4; first held-out: fixed 4/6, adaptive 3/6. | Preserve the first-pass source-A scores and the unchanged frozen key, including its diagnosed oracle defect. Fixed collection is the current measured baseline. |
| v0.2.0 engineering validation | Local checks and [hosted CI at `60ae8c5`](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50365814828) passed 205 tests and all prior offline gates. The development `offline_reference` evaluation passed 4/4 for both strategies. Hosted checks also passed the temporary-copy regression drill, Docker build, and container samples. | These results are not a Bedrock quality pass. No live-quality pass for the later head is claimed from source-A captures. General state/claim hardening uses independently handcrafted unit tests. |
| v0.2 static deployment | [Pages deployment at `60ae8c5`](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50366046208) succeeded. | HTTP status and SHA-256 checks compare all nine deployed files with the reviewed build. This verifies artifact integrity, separately from visual browser interaction. [Preview release evidence](https://github.com/Santhosh2Bhat/sentinelai/releases/tag/v0.2.0). |
| Investigation replay | Page, stepped sources, usage, local feedback download, and four latest-development Bedrock captures, including a failure, with source-A provenance. Node VM behavior checks passed. | The UI distinguishes fallback safe stops from completed abstentions. Actual visual browser verification remains pending. Playback and a scripted feedback download supply no human-pilot evidence. |
| v0.2.1 protocol and local checks | Source D passed 217 local tests, including validated-batch selection and reopened-journal recovery. Development and validation reference gates pass 4/4 for both strategies. | `adaptive-2` journals cannot resume `adaptive-1` state. Use the [current workflow status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml) and release validation receipts for hosted checks. |
| First v0.2.1 live validation | Both fixed and adaptive paths passed strict checks on all four cases with zero fallbacks; all 19 calls reported usage. | Fixed remains the baseline: 13 reads / 4 calls versus adaptive 11 reads / 15 calls, with lower tokens and latency. New live responses were single-action; batch robustness comes from local tests. |
| Browser interaction | Visual verification pending. | Inspect the local and public screens, evidence links, step controls, blank feedback state, downloads, custom import errors, and console. |
| Owner self-test | One chat self-report received on December 18, 2026 UTC: the finding/safe-stop distinction and citations were clear. | Qualitative owner clarity only; no observed session, timing, edits, or feedback JSON received. This is separate from external analyst validation. |
| External analyst pilot | Pending; no reviewer observations recorded. | Follow the protocol below before reporting time savings, satisfaction, or adoption. |
| Independent representative validation | Pending. | Requires separately labeled representative evidence and an external reviewer. |

The audit fixtures were separately agent-authored on December 18, 2026 from the documented evidence contract, without reading the new handoff implementation. Their labels were frozen before the first execution. They cover legacy Inline Results, unsupported end actions, incomplete identity with a single expectation, packet/connection scope, late out-of-order records and normalized identities, unrequested conflicting ends, wrong-device/instance distractors, and synthetic prompt-looking free text. The first run found a recommendation bug; after repair these cases became regression coverage. They are not an independently human-reviewed holdout.

| Frozen file | SHA-256 |
|---|---|
| [Audit cases](../../sentinelai/fixtures/investigation-audit-cases.json) | `79e4863e22fb58595327b2992f01df94de46eaeea5cdb2050c2401637fa17e7b` |
| [Audit answer key](../../sentinelai/fixtures/investigation-audit-answers.json) | `c3c634bf05691ddd7cbde23c548fb9035ad17815b109409fa9a9cf776e1f5614` |

The adaptive development and held-out fixtures were newly agent-authored and frozen on December 18, 2026 UTC before implementation validation. Their author checked the existing event/checklist contracts, context schema, domain semantics, guidance references, and cost bound without consulting the adaptive implementation or its outputs. They use synthetic records and the bundled public Cisco corpus; they are not human-reviewed. There are four development cases and six held-out cases. Held-out labels stayed outside implementation work until two development measurements and the source-A freeze; both paired strict development gates had failed. The first held-out run has now exposed the set. Its frozen artifacts and raw score remain unchanged, and it is no longer an unseen validation set for future code. Each case fits at most three context artifacts plus one guidance read; the adaptive maximum is five model calls including finish, and the fixed collector uses at most four reads plus one drafting call.

| Frozen adaptive file | SHA-256 |
|---|---|
| `adaptive-dev-cases.json` (4 cases) | `02bdf03e4e1ce97b0032e93316370cf81e89961b994debf815ca7a4982d1a5d8` |
| `adaptive-dev-answers.json` (4 labels) | `3d3163abfd5a8d907b92484a8a1ca4123273d1fdf65c04e8c305a4f3e21241ce` |
| `adaptive-holdout-cases.json` (6 cases) | `c0ff3e3b0301cd585e9f65a7d533ebc4396a10dad1cfb8dd97a16b27a1613497` |
| `adaptive-holdout-answers.json` (6 labels) | `ff0fd996940918c1ce1423aa48a6b429a7c145721f2fd3d80652fbb12e886ddb` |

### New policy live measurements

Three saved JSON reports record metered `global.anthropic.claude-opus-5-5` execution with the unchanged dataset and answer-key hashes recorded above. The latest development and first held-out runs use [frozen source A, `0ccb2fb`](https://github.com/Santhosh2Bhat/sentinelai/tree/0ccb2fbd38969e3f6f1b8b72a04139c9512b48d9). The first development run is retained as the earlier measurement, before the evidence-quality guidance guard was tightened. Every paired strict run failed. Full quality combines outcome match, evidence coverage, guidance support, correct abstention, and a result that did not fall back.

| Run | Strategy | Required evidence | Guidance check | Abstention check | Calls with usage | Paired strict gate |
|---|---|---:|---:|---:|---:|---|
| First development | Fixed | 4/4 | 3/4 | 4/4 | 4/4 | FAIL |
| First development | Adaptive | 4/4 | 4/4 | 4/4 | 16/16 | FAIL |
| Latest development | Fixed | 4/4 | 4/4 | 4/4 | 4/4 | FAIL |
| Latest development | Adaptive | 3/4 | 4/4 | 3/4 | 14/14 | FAIL |
| First held-out | Fixed | 4/6 | 6/6 | 5/6 | 6/6 | FAIL |
| First held-out | Adaptive | 3/6 | 6/6 | 5/6 | 19/19 | FAIL |

[Calls, reads, token counts, fallbacks, and latency for all three runs](../../README.md#measured-policy-results) show no measured adaptive advantage. All 63 calls reported usage. The latest-development fixed collector passed 4/4 full checks against adaptive’s 3/4. First held-out full quality was fixed 4/6 and adaptive 3/6; outcome labels alone matched 4/6 for each. Lower adaptive read totals include failed early exits and are not a successful-investigation efficiency result. Recommend fixed collection as the current measured baseline and keep adaptive selection experimental.

The first development failure was an extra guidance citation on an evidence-insufficiency handoff. The latest development run fixed that output contract but recorded an adaptive invalid-tool fallback. First held-out execution recorded two adaptive invalid-tool fallbacks and one fixed invalid-handoff fallback caused by observation IDs in the event citation field. These failures remain visible alongside the oracle disagreement below. Later general state/claim hardening uses independently handcrafted unit tests; it does not turn these source-A results into a live pass of a later release head.

### First held-out oracle disagreement

The frozen `c056` key expects `insufficient_evidence` and requires `p001`, `p002`, and `d001`. The selected intrusion is SID `2014015`. `p001` is SID `2014815`, so the engine’s device/SID scope filter correctly removes it from the catalog and valid citations. Its required citation is therefore unreachable. This is a defect in the agent-authored answer key, not evidence that a model should cross the scope boundary.

The reachable `p002` snapshot claims revision `r-1b4` is valid from 04:20 UTC with no end, covering the 05:15 event. Deployment history `d001` says `r-3e7` is active from 04:10 UTC. The engine explicitly treats an event-time applicable snapshot whose revision disagrees with history as `conflicting_evidence`; both strategies cited `p002` and `d001` and selected that outcome. The key author instead treated the wrong revision as unusable evidence and labeled the result insufficient. The contract had not settled whether revision agreement was a prerequisite for applicability or whether the two validity claims constituted a contradiction. The engine’s conflict interpretation is defensible; the citation requirement is definitely incompatible with its scoped tool contract.

The four frozen files, their labels, and all first-pass scores remain unchanged. A new `audit_policy_answers` preflight detects `c056 / unreachable_required_evidence / p001`. Future `eval-policy --suite holdout` invocations stop with `blocked_reason: invalid_evaluation_oracle` and zero model calls; they do not silently rescore or relabel the case. Three independently handcrafted oracle tests cover the preflight. CI asserts the known invalid-oracle block and runs the development reference gate; this is not a strict held-out quality pass. No revised label, excluded case, or adjusted success rate is used to improve the reported result. Clarifying this contract and constructing a separately reviewed future case would be new evaluation work; the exposed case now serves as a diagnostic regression example. It does not establish production accuracy or external analyst usefulness.

### v0.2.1 validation provenance and results

A different authoring agent and a blind reviewing agent created four new synthetic cases from the permitted contracts and public Cisco guidance. Neither agent read the old cases, adaptive engine, reference controller, or model outputs. The implementation team did not open the new cases or answers until after freezing source D, `f89701ffdad7688925c00ae187c253e4be1db7fc`. The fixture freeze time was **2026-12-18 19:09:53 UTC**. Agent independence and blind review are not human review or representative production validation.

| Frozen validation artifact | SHA-256 |
|---|---|
| `adaptive-validation-cases.json` (4 cases) | `b1a67728cac752d8d8218b25ae39c2a1bcb9518c4496fbfa2e748d96d8abca3f` |
| `adaptive-validation-answers.json` (4 labels) | `2d2c19ccc8cc85c48457f402079eb85c0c15c950150128dd46545e487346cbaf` |
| First validation report | `9e82c95342ca432249e631bd9e1a4e823906e3466a6cca04f4c447d2d236ed17` |

The first saved `--suite validation --bedrock --require-quality` comparison used `global.anthropic.claude-opus-5-5`, found no oracle issues, and passed the paired strict gate. Each strategy scored 4/4 outcome matches, required-evidence checks, guidance checks, and abstention checks, with zero fallbacks. All 19 model calls reported usage.

| Strategy | Outcome matches | Full quality | Fallbacks | Reads | Model calls | Calls with usage | Input / output tokens | Median case latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fixed | 4/4 | 4/4 | 0 | 13 | 4 | 4/4 | 9,506 / 1,277 | 3,605.5 ms |
| Adaptive | 4/4 | 4/4 | 0 | 11 | 15 | 15/15 | 37,002 / 2,779 | 8,751.5 ms |

Two fewer local reads did not offset adaptive’s 15 versus four model calls, higher tokens, or higher median latency. Keep fixed collection as the measured baseline and adaptive selection experimental. This tiny synthetic comparison establishes no adaptive quality advantage, human usefulness, or generalization. Source-D traces are separate release evidence; the public replay keeps all four original source-A development cases, including its failure, for the owner self-test, whose later chat response reported clarity.

No live response contained a proposed batch, so this run has no `proposed_read_count` fields. Batch selection and recovery are validated by local tests, not by this live pass. A different case set, changed source-ID instructions, and the earlier successful baseline diagnostic prevent a causal attribution to protocol normalization. The old failures, oracle defect, and frozen labels remain intact. After the first execution, this validation set is exposed; later reruns are regression or diagnostic measurements, not a new fresh holdout.

### Analyst pilot protocol

1. Invite one or two consenting firewall or platform engineers to use only the public synthetic cases on `/investigation.html`. Record a reviewer label, experience band, date, recording ID, case IDs, and source commit; keep identifying information out of the shared report. Keep an owner self-test in a separate session category.
2. Agree on an acceptable handoff: distinguish Snort and connection scope, cite supporting records, preserve uncertainty, and propose a relevant next check. Do not expose the answer key while the reviewer works.
3. Give each reviewer comparable cases with and without the replay, alternate the order, and time presentation through an accepted handoff. In the replay, ask them to step through the observations and open supporting citations before choosing an assessment at the final step. Log raw seconds, edits, incorrect claims, and references opened. With so few reviewers, describe observations rather than a statistically established effect.
4. Ask what needed correction, what was confusing, and whether they choose another case. Have the reviewer select their own assessment, optionally enter actual review time and a note, and choose **Download my feedback**. The page sends nothing to a server; obtain the downloaded artifact from the reviewer with permission. Record their actual words and keep owner feedback separate from external feedback.
5. Pick one observed failure, save a de-identified case and reviewed label before tuning, repair it, and record before/after results at the same commit boundaries. Stop or revise a feature if it adds time or unsupported confidence.

Owner chat self-report, **December 18, 2026 UTC**: after being asked to try “Detection mode” (`c047`) and “Invalid response: safe stop” (`c032`) and inspect a citation, the owner reported that the distinction and citations were clear. The recording is from source A (`0ccb2fb`). The browser interaction and frontend version were not observed; timing, edits, repeat use, and a feedback JSON artifact were not provided. This is one self-reported clarity result, not external analyst validation or measured usefulness.

Fill the following table only after observing a session. Dashes mean uncollected, not zero. The chat self-report above is separate.

| Session type / reviewer label | Recording / case / commit / order | Method / feedback artifact | Seconds to accepted handoff | Edits / unsupported claims | Correction or friction observed | Tried another case? |
|---|---|---|---:|---|---|---|
| Pending external pilot | — | — | — | — | No observations recorded | — |
| Pending observed owner session | — | — | — | — | Session not observed; chat self-report recorded above | — |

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
