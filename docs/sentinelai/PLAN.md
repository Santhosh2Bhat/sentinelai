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
| 3.1 Freeze cases | Versioned synthetic investigation cases and a separate answer key complement the labeled guidance queries. | Cases cover incomplete evidence, distractors, duplicates, and conflicts. Only the local evaluator receives the answers. |
| 3.2 Build retrieval and one bounded workflow | The CLI uses LangGraph and defaults to Claude Opus 5.5 on AWS Bedrock for scoped lookups. Haiku 4.5 remains an explicit budget or historical choice. The offline guidance comparison measures release-filtered keyword and hybrid retrieval on the same labeled queries. | Verify guidance citations and compare coverage, relevance, and abstentions. The agent records its steps and falls back when it cannot validate the recommendation. |
| 3.3 Compare the three strategies | The current global Opus 5.5 comparison completed eight frozen synthetic cases. Next-check scores were rules 8/8 and both Claude paths 4/8 including two rules fallbacks each. Both assisted six cases and scored 2/6 assisted next checks. All findings and case evidence were preserved at 8/8 with zero unsupported assisted citations. Keyword retrieval passes all 12 frozen queries. Run `--bedrock --compare-fixed --model opus-5.5 --inference-scope global` with an approved profile to repeat the configuration. | Opus completed the eligible lookups, but the flow still limits four incomplete or conflicting cases to generic record review instead of the labeled specific next checks. Improving that workflow and measuring analyst usefulness remain open. |

Keep the Python findings authoritative in all three strategies. The Claude paths share the starting facts, model, lookup limit, and strict local handoff and evidence checks. Opus uses adaptive thinking at medium effort, a 4,096-token output cap including reasoning, automatic tool selection, and native JSON schema handoffs. Each model-selected investigation remains bounded to lookup and draft calls, with a 120-second read timeout and no SDK retries. Refused, invalid, or token-limited responses return the rules report without an automatic model downgrade. A resumed checkpoint must use the same model and inference scope. [AWS Opus 5.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-5.html)

The current Opus fixed path used six calls, 5,157 input tokens, and 269 output tokens; the model-selected path used twelve calls, 11,008 input tokens, and 1,366 output tokens. All calls reported usage. Median case latencies including fallbacks were 1,734.6 ms and 4,045.5 ms. The historical global Haiku 4.5 comparison scored 4/8 and 6/8 next checks including two and six fallbacks, with assisted-only scores of 2/6 and 0/2. Use `--model haiku-4.5` explicitly to repeat that earlier configuration; its complete usage metrics remain in the README. Rules remain strongest on these cases.

Use only the bundled synthetic evidence and an approved AWS profile for the global Bedrock evaluation: requests can be processed in supported AWS commercial Regions worldwide. The CLI retains US inference as its default for accounts approved for that profile. The demo account's global Fable 5.2 probe was denied by IAM and its global Opus 5.5 probe succeeded, so Opus is the strongest appropriate model verified for this account without changing IAM. Demo commands must select `--inference-scope global` explicitly. Record AWS inference usage in the comparison. The local baseline and public sample demo stay available without inference charges. [Run the three-way comparison](../../README.md#compare-rules-fixed-lookup-and-model-selected-lookup) · [AWS global routing](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

## Phase 4 · Dec 21–27 · Get feedback and prepare the interview

| Subphase | Deliverable | Exit check |
|---|---|---|
| 4.1 Observe a user | Ask one or two firewall or platform engineers to try public cases and review the handoff. | Capture examples of corrections, time to a usable handoff, and whether they chose another case. |
| 4.2 Fix and measure | Address one concrete failure or confusing decision and add it to the regression suite. | The before and after results are recorded with sample counts and dataset provenance. |
| 4.3 Tell the story | Record a three minute demo and rehearse architecture, evaluation, and tradeoffs. | You can demo a conclusive result, an unknown result, and one case that changed the design. |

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
| **Docker and CI/CD** | Hosted CI passed 76 tests and all offline evaluations, built the pinned image, and verified the dashboard, normalized sample API, and native syslog example. GitHub Pages deployed the synthetic demo. A deployment drill successfully rolled back to the initial release and restored the current release, with live files matching the reviewed build by SHA-256. [CI evidence](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237971319) · [Rollback](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237591016/job/154944281721) · [Restore](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548/job/154944605316) · [Published demo](https://santhosh2bhat.github.io/sentinelai/) |
| **Role-specific cloud platform** | When time and access permit, exercise one deployment or lab on the platform relevant to the role. Show how it is configured, the minimum permissions used, health and log checks, and how the environment is removed or rolled back. |
| **Observability, reliability, and scale** | Investigation traces report step latency, fallback codes, and Bedrock token counts alongside usage coverage. `bench-api` exercises the local checklist API with 120 requests, up to 8 concurrent, at 500 events per import. It measures latency and throughput, checks evidence isolation, and verifies that a valid import succeeds after an oversized one is rejected. |
| **Human review and analyst impact** | The local dashboard and `review` command record an approval, edit, or rejection against a report, preserving its findings and citations. Dashboard reviews download the source report and decision with a SHA-256 binding. API and CLI parity tests verify all three decisions. Observe analysts on public or approved cases and record sample counts, time to a usable handoff, and what changed because of their feedback. |

**Production-ready for a defined deployment** requires passing the relevant checks at its declared workload and documenting how the service is operated. **Production-proven** requires authorized representative inputs, real user activity, and evidence of ongoing operation under those conditions.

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
