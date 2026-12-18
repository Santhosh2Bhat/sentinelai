# SentinelAI architecture and workflow

SentinelAI helps a security analyst review one Cisco Secure Firewall Threat Defense (FTD) intrusion event. It shows the Snort 3 Inline Result and the associated connection end action as separate findings. The handoff cites each source record, identifies gaps, and suggests a next check. The adaptive policy workflow can also read event-time policy snapshots and deployment history before proposing an explanation supported by Cisco guidance.

## 1. System overview

```mermaid
flowchart LR
    FTD[Cisco FTD with Snort 3] --> LOG[FTD syslog or normalized export]
    LOG --> IN[Import and validate]
    API[Local FastAPI checklist endpoint] --> IN
    IN --> PICK[Select one intrusion event]
    LIST[Saved checklist and run window] --> PICK
    PICK --> FACTS[Interpret the Inline Result]
    PICK --> CONTEXT[Correlate connection start and end events]
    FACTS --> REPORT[Baseline report with evidence IDs]
    CONTEXT --> REPORT
    REPORT --> REVIEW[Analyst reviews and downloads handoff decision]
    REPORT --> VERIFY[Compare supplied expectations]
    VERIFY --> REVIEW
    VERIFY -.-> AGENT[Original bounded LangGraph agent]
    VERIFY -.-> POLICY[Adaptive Python policy loop]
    EXPORTS[Policy snapshots and deployment history] -.-> POLICY
    POLICY -.-> MODEL
    AGENT -.-> MODEL[Claude on AWS Bedrock]
    MODEL -.-> CHECK[Validate suggestions and evidence references]
    CHECK -.-> REVIEW
```

The solid path shows the rules workflow. The CLI supports manual triage, bundled cases, and saved checklists. The local FastAPI endpoint runs a checklist against a submitted export using the same Python core as the CLI. The local screen uses that endpoint to review a bundled or user-supplied run. The dotted paths show two optional CLI investigations: the original bounded LangGraph handoff and the adaptive policy loop.

| Component | Responsibility | Status |
|---|---|---|
| **Cisco FTD and FMC** | FTD inspects traffic and generates events. FMC, the Firewall Management Center, exposes the intrusion and connection records an analyst reviews. | Source semantics. Import normalized JSON or supported FTD security-event syslog. The bundled examples are synthetic. |
| **Parser** | Maps supported FTD syslog fields to the normalized record contract and validates records with Pydantic. Accepts JSON objects, arrays, and JSON Lines. Each record gets a batch-local ID and a source position. | [Record validation](../../sentinelai/records.py) · [FTD syslog parser](../../sentinelai/ftd_syslog.py) |
| **Correlation** | Finds connection records for a selected intrusion event by its exact four-field identity. | Implemented in [triage.py](../../sentinelai/triage.py). |
| **Assessment** | Interprets the Inline Result and recorded connection action separately. Returns evidence and a next check in a typed report. | Implemented in [triage.py](../../sentinelai/triage.py). |
| **Policy check and checklist** | Compare expected outcomes with observed evidence. A checklist selects each intrusion by device UUID, signature ID, and test window. | Implemented in [policy.py](../../sentinelai/policy.py) and [checklist.py](../../sentinelai/checklist.py). |
| **Interface** | The CLI lists records, runs triage or a checklist, and prints text or JSON. The local screen submits checklist runs and lets an analyst approve, edit, or reject a recommendation. It downloads the source report and a decision bound to the report's exact bytes by SHA-256. | [CLI](../../sentinelai/__main__.py) · [Local API](../../sentinelai/api.py) · [Investigation screen](../../sentinelai/web/index.html) · [Shared review validator](../../sentinelai/review.py) |
| **Original LangGraph agent** | One read-only lookup followed by a cited next check; at most two model calls. Retained as the v0.1 baseline. | [Investigation workflow](../../sentinelai/investigation.py) · [Bedrock adapter](../../sentinelai/bedrock_model.py) |
| **Adaptive policy investigator** | An explicit Python state loop chooses reads after observing earlier results; at most four reads and five model calls including finish. A verifier checks scope, time, revision, guidance, and the proposed outcome. | [Adaptive engine](../../sentinelai/adaptive_investigation.py) · [Policy context contract](../../sentinelai/policy_context.py) |
| **Policy run journal** | Persists scoped state, selected tool actions, write-ahead provider attempts, leases, and results in private SQLite files; explicit reconciliation handles uncertain requests. | [Journal](../../sentinelai/adaptive_run_store.py) · [CLI](../../sentinelai/adaptive_cli.py) |
| **Investigation replay** | Steps through a recorded synthetic run, exposes sources and usage, and downloads a reviewer’s chosen feedback locally. Playback makes no model calls or feedback writes to a server. | [Replay page](../../sentinelai/web/investigation.html) · [Recording builder](../../sentinelai/policy_replay.py) |
| **MCP** | A local stdio client reads normalized evidence from one case selected at startup. The same scope check applies to the agent and the MCP tool. | [Server](../../sentinelai/mcp_server.py) and [shared case lookup](../../sentinelai/case_evidence.py). |
| **Evaluator** | Scores rules, guidance, original handoffs, and the new fixed-collector/adaptive policy comparison against separate answer keys. Offline reference execution is labeled separately from Bedrock quality. | [Rules](../../sentinelai/cases.py) · [Guidance](../../sentinelai/guidance.py) · [Original investigation](../../sentinelai/investigation_eval.py) · [Policy evaluation](../../sentinelai/adaptive_evaluation.py) |

Follow the [code walkthrough](README.md#code-walkthrough) from the input contract through the report and HTTP response.

## 2. The investigation, step by step

1. **Import and validate.** The analyst supplies up to 1 MiB and 500 events as normalized JSON or explicitly selected FTD security-event syslog. Syslog IDs `430001`, `430002`, and `430003` map to `intrusion`, `connection_start`, and `connection_end`. Native input requires an ISO sender timestamp with a timezone. The workflow uses that timestamp for the timeline and intrusion selection, and uses `FirstPacketSecond` for correlation. Invalid input produces a source location and error where available.
2. **Create evidence references.** `r001` means the first record in this import. The report preserves the line or record number so the analyst can check the original. This evidence ID identifies one record. The Cisco connection identity can be shared by several records in that connection.
3. **Correlate connection context.** Match device UUID, first packet time, connection instance ID, and connection counter. Cisco documents this combination as the connection identity. SentinelAI compares the UUID without regard to case and normalizes first packet time to UTC. It orders matches by event time and omits exact duplicates from the related view while counting them. A partial match supplies no verified join. IP addresses, ports, and protocol can describe a record but do not replace that identity. [Cisco event field definitions](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html)
4. **Interpret the selected intrusion's Inline Result.** Use the FMC 7.2+ Snort 3 labels. The handling of each result is scoped to what the intrusion record says.
5. **Assess matching end records.** A start is initial context. A matching end can report `Allow`, `Block`, or `Block with reset`. The report groups the two block actions as a blocked connection and preserves the original label in evidence. An absent end or unsupported action leaves the outcome unknown. An allowed and a blocked result on matching end records need human review. The connection action reports the firewall's decision and cannot establish end-to-end delivery. [Cisco connection logging](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/720/management-center-admin-72/events-connection-logging.html) · [Cisco connection actions](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/720/management-center-admin-72/events-connection-secint.html)
6. **Return the handoff.** Show the selected intrusion record, observed Inline Result, any matching connection evidence, and the next check. The intrusion and connection records have different scopes, so a report can show a packet drop and a connection action of `Allow` together.
7. **Compare expectations when supplied.** A single triage call can verify either finding or both. A saved checklist applies the same comparison to each uniquely matched intrusion. The run window limits intrusion selection. Connection evidence in the same export can follow the window. Missing or ambiguous intrusion matches are inconclusive. When multiple records match, the run cites each candidate for review. Recommendations follow only the supplied expectations: conflicting ends do not redirect a Snort-only mismatch, and Snort context does not redirect a connection-only next check.

In two public FTD 7.2 lab captures, removing only the collector display prefix left the original device timestamp and payload. The Snort 3 `Block` message imported as blocked at the intrusion scope. The Snort 2 `Dropped` message imported with its original label and an unknown Snort outcome. Both connection outcomes remained unknown. A separate published `430003` payload lacked its sender timestamp, and a legacy `430002` example used a calendar header without an explicit year or timezone. The importer rejected those excerpts as published. The bundled three-event example is synthetic. [Cisco FTD 7.2 lab captures](https://community.cisco.com/t5/tkb-%E3%82%BB%E3%82%AD%E3%83%A5%E3%83%AA%E3%83%86%E3%82%A3-%E3%83%8A%E3%83%AC%E3%83%83%E3%82%B8%E3%83%99%E3%83%BC%E3%82%B9%E3%83%89%E3%82%AD%E3%83%A5%E3%83%A1%E3%83%B3%E3%83%88/ftd-snort-2-%E3%81%A8-snort-3-syslog-%E3%83%95%E3%82%A9%E3%83%BC%E3%83%9E%E3%83%83%E3%83%88%E3%81%AE%E9%81%95%E3%81%84%E3%81%AB%E3%81%A4%E3%81%84%E3%81%A6/ta-p/4675294) · [Connection end excerpt](https://community.cisco.com/t5/network-security/collecting-fmc-logs-including-user-requested-urls-through-syslog/td-p/5243288) · [Connection start examples](https://community.cisco.com/t5/tkb-%E3%82%BB%E3%82%AD%E3%83%A5%E3%83%AA%E3%83%86%E3%82%A3-%E3%83%8A%E3%83%AC%E3%83%83%E3%82%B8%E3%83%99%E3%83%BC%E3%82%B9%E3%83%89%E3%82%AD%E3%83%A5%E3%83%A1%E3%83%B3%E3%83%88/ftd-prefilter%E5%8F%8A%E3%81%B3-access-control%E8%A8%AD%E5%AE%9A%E6%99%82%E3%81%AE-syslog%E5%87%BA%E5%8A%9B%E4%BE%8B/ta-p/4185027)

| Inline Result | What it establishes |
|---|---|
| `Alert` | Snort recorded a rule match. |
| `Drop` | Snort dropped the matching packet. |
| `Block` | Snort dropped the matching and subsequent packets on the connection. |
| `Reject` | Snort rejected the matching packet and blocked further traffic on the connection. |
| `Partial Block` | The connection was blocked after some traffic may already have passed, including the triggering packet. |
| `Would drop`, `Would block`, `Would reject` | The record describes the action the rule would have taken. It supplies no evidence that the rule enforced that action. |
| Missing or unsupported result | Intrusion handling remains unknown. |

Cisco documents the actions and label changes between FMC 7.1 and 7.2, and describes the partially dropped result in the intrusion guide. [Snort 3 rule action logging](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/snort3/snort3-custom-policies/intrusion-policies/t_editing_snort_3_intrusion_policies.html) · [Cisco intrusion event fields](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/760/management-center-admin-76/events-intrusion.html)

### An example you can demonstrate

The synthetic [three-record file](../../examples/sentinelai-alerts.jsonl) shows a `Would drop` intrusion on a connection that logged an end action of `Allow`.

| Record | What the log says | How SentinelAI uses it |
|---|---|---|
| `r001` | Intrusion with Inline Result `Would drop` | The selected Snort event reports a hypothetical packet drop. |
| `r002` | Matching connection start | Timeline and initial context. |
| `r003` | Matching connection end with Action `Allow` | Separate evidence for the logged connection action. |

```bash
python3 -m sentinelai alerts --file examples/sentinelai-alerts.jsonl
python3 -m sentinelai triage --file examples/sentinelai-alerts.jsonl --alert r001
python3 -m sentinelai triage --case ftd-drop
python3 -m sentinelai triage --case ftd-block
```

Show why the report for `r001` can say `Would drop` and `Allow` at the same time. Then show how the intrusion scope changes in the bundled `Drop` and `Block` cases.

## 3. Where the AI fits

### Original v0.1 LangGraph workflow

The LangGraph workflow starts from a selected checklist result. Its Bedrock requests include verified comparison fields and permitted evidence IDs. A lookup can add a record type or a public Cisco passage. The local report retains the case label and source locations. The exact timestamps stay in the source records. Python owns the baseline result, and the graph records each step's status and elapsed time.

The default `--model opus-5.5` uses `us.anthropic.claude-opus-5-5`; explicit global scope uses `global.anthropic.claude-opus-5-5`. Opus uses adaptive thinking at medium effort with a 4,096-token output cap including reasoning. Its lookup call uses automatic tool choice, and its handoff uses native JSON schema output. The adapter allows 120 seconds for a response and disables SDK retries. `--model haiku-4.5` retains the existing dated Haiku profiles for budget comparisons. Reproducing historical measurements also requires their workflow commit and dependencies. [AWS Opus 5.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-5.html)

1. Passing cases, cases without evidence, ambiguous intrusion selection, and conflicting requested end actions return a rules handoff with zero model calls. On an actionable case, the model-selected path requests one of two tools. It can look up Cisco guidance for the selected FMC release or read verified details from one cited record. In the fixed-lookup path, Python chooses the lookup from the case facts.
2. Application code validates the request, then returns scoped evidence or guidance. The graph stops if the request fails or the search finds no supported guidance.
3. The drafting call selects a next check and supplies citation IDs. The model-selected path reaches this call after tool selection, while the fixed-lookup path makes this one model call after a successful lookup. A typed local candidate binds an evidence-collection or source-field review check to the exact cited records that support it. Without retrieved guidance, the schema allows only that candidate and its supporting evidence IDs. A policy or inspection-mode recommendation requires release-matched retrieved guidance. Verified facts carry `requires_guidance`; choosing `read_evidence` for such a case stops with `guidance_required` before drafting. The same guard checks a restored lookup. Application code validates the selection and citation support, then presents approved wording alongside the rules report.
4. If the model is unavailable or returns an invalid suggestion, the application returns the baseline report. Refusals, rejected completions, and token-limit responses discard the partial answer. The workflow never automatically downgrades the model. A human reviews the result in either path.

The experiment asks whether adaptive checks or a clearer handoff save an analyst time. Application code owns the findings from the logs. Log text is treated as data, and the agent's tools are limited to read-only lookups. Native schema output still passes the same strict local handoff and evidence validation. The CLI can save a local SQLite checkpoint after a successful lookup and resume at drafting with matching inputs, model, and inference scope. Workflow fingerprint version 2 rejects checkpoints from the earlier handoff flow. A redacted trace reports step timing, model attempts, and provider-reported token usage. Signature and reason free text are excluded from model inputs and tool results; audit canaries verify that boundary. [Checkpoint and trace commands](../../README.md#investigate-a-case-with-claude-on-aws-bedrock)

### Adaptive deployed-policy loop

`investigate-policy` uses an explicit bounded Python state loop. It does not use LangGraph. The selected normalized event and deterministic comparisons are preloaded; the artifact catalog initially exposes only IDs, kinds, and revision identifiers. It learns policy values from tool responses and chooses its next action after each observation. No route or policy conclusion is precomputed for it.

```mermaid
flowchart LR
    EVENT[Preloaded normalized event] --> CHOOSE[Model chooses next action]
    CATALOG[Artifact catalog] --> CHOOSE
    CHOOSE --> READ[Read policy or history / search guidance]
    READ --> OBS[Validate and append observation]
    OBS --> CHOOSE
    CHOOSE --> FINISH[Propose outcome and citations]
    FINISH --> VERIFY[Python verifies support and specificity]
    VERIFY --> HANDOFF[Validated handoff or visible fallback]
    JOURNAL[Private journal: leases, actions, attempts, results] -.-> CHOOSE
    JOURNAL -.-> READ
```

The state permits four read operations and at most five model calls including finish. Policy snapshots contain device UUID, SID, revision, capture time, validity interval, inspection mode, and effective rule action. Deployment histories contain ordered effective times and revisions for one device. IDs and types are validated locally; unknown metadata is rejected. Signature and reason free text are excluded from model inputs and tool results.

The verifier requires matching device/SID scope and a policy interval that covers the relevant time. Deployment history must support the active revision. Interpretations of policy and hypothetical Inline Results require release-matched Cisco guidance. The proposed outcome must be the most specific supported result: consistency, event/policy conflict, a deployment change after the event, insufficient evidence, or contradictory evidence. Stale, unavailable, or partially matching artifacts cannot be combined into an invented policy. These conclusions preserve the distinction between recorded action, plausible explanation, network delivery, and root cause.

The fixed collector uses the same preloaded event, source artifacts, guidance, read budget, and verifier. It collects within four reads and makes one drafting call. The adaptive path spends a model call on each decision. Live measurements currently favor fixed collection as the policy baseline; adaptive selection remains experimental. Reduced read counts that include early failures do not establish an efficiency gain.

The policy journal uses owner-only SQLite files, input/model fingerprints, compare-and-swap leases, persisted tool actions, and provider-attempt records written before invocation. Completed runs can return their cached result, and permitted interrupted runs can continue with `--resume`. An interrupted provider call may have executed and incurred a charge even when no reply was saved. The journal blocks ordinary resume in that uncertain state; `recover-policy-run --acknowledge-possible-repeat --note ...` records operator reconciliation, and a subsequent explicit resume may repeat the call. This is recoverable local state, without an exactly-once provider guarantee. [Commands](../../README.md#resume-or-reconcile-a-policy-investigation)

### Protocol robustness and journal version

The v0.2.1 protocol accepts a validated batch of two to four read proposals but executes only the first. It validates every entry before selection; malformed, duplicate, mixed read/finish, oversized, or otherwise invalid batches fail without executing a read from that batch. Unselected proposals are discarded. The next decision uses a fresh projection with the selected read’s observation, preserving four reads and five model calls as the run limits. Only a valid proposed batch records `proposed_read_count`.

Tool and source descriptions identify `r...` as events, `p...` as policy snapshots, `d...` as deployment histories, and guidance IDs as passages. `o...` identifies an observation row and cannot replace a source citation. The fingerprint is now `adaptive-2`; `adaptive-1` journals cannot resume under it. Start a new journal rather than treating this as a migration. Reopened-SQLite tests verify reuse of the persisted selected read without another inference or duplicated usage; uncertain-provider reconciliation still requires the explicit acknowledgement described above.

## 4. How it is evaluated

```mermaid
flowchart LR
    CASES[Synthetic cases based on documented semantics] --> BASE[Rules baseline]
    CASES -.-> AI[Optional Claude investigation]
    BASE --> SCORE[Compare with the separate answer key]
    AI -.-> SCORE
    SCORE --> RESULTS[Case results and failure analysis]
```

The original rules baseline passes all 16 bundled synthetic triage cases. The scorer checks the reported Inline Result, connection outcome and reason, selected and related record IDs, citations, and duplicate count. Cases cover hypothetical and enforced IPS actions, missing or conflicting end evidence, and near matches on the connection key. [Cases](../../sentinelai/fixtures/cases.json) · [Answer key](../../sentinelai/fixtures/answers.json)

The original v0.1 investigation evaluator selects `--suite regression` (default) or `--suite audit`, each with eight synthetic checklist cases and a separate answer key. The audit cases were separately agent-authored, with hashes frozen before the first run. They found a request-scope bug: rules next checks scored 7/8 before repair and 8/8 afterward, while findings and evidence remained 8/8. These repaired cases are now regression coverage, without external human review. [Provenance and hashes](PLAN.md#release-evidence-and-remaining-validation)

The original `eval-investigation` CLI always gates rules findings, evidence, and next checks. Assisted results must preserve those findings and have supported citations. `--require-quality` requires `--bedrock` and also requires correct supported assistance for every actionable case and correct abstention on each labeled deferral. A fallback on an actionable case cannot satisfy that stricter gate. The report includes suite, dataset and answer-key hashes, per-case timing, usage coverage, and traces. The final strict global Opus runs of that v0.1 workflow passed both suites: each path scored 8/8 findings, evidence, and next checks per suite, with zero unsupported assisted citations. Regression assistance scored 4/4 with 4/4 correct deferrals; audit assistance scored 6/6 with 2/2 correct deferrals. All 30 calls reported usage. Model-selected lookup doubled calls without improving these synthetic scores. [Historical v0.1 live usage and latency](../../README.md#current-workflow-comparison)

The earlier global Opus workflow at `da8c9d7` scored 4/8 next checks in both Claude paths, including two rules fallbacks each, and 2/6 assisted next checks. It restricted four incomplete or conflicting cases to generic record review. The still earlier Haiku workflow at `293c7df` scored 4/8 and 6/8 including fallbacks, and 2/6 and 0/2 assisted next checks. The model change alone did not fix that workflow. Current code adds supported local candidates, request-scoped recommendations, and explicit deferral. Historical numbers and workflow links remain in the [README](../../README.md#historical-opus-55-comparison-at-da8c9d7); choosing an old model on new code does not reproduce them. Analyst usefulness remains unmeasured.

The CI regression drill changes one next-check return in a temporary package copy. Evaluation must fail at 7/8 next checks with findings and evidence still 8/8, then pass at 8/8 when the original file is restored. The real checkout remains unchanged.

Release-filtered keyword retrieval passes all 12 labeled queries, with the full requested passages found for all eight answerable queries and four correct abstentions. The optional offline hybrid comparison uses the same cases. [Guidance evaluation](../../README.md#retrieve-cisco-guidance)

The new `eval-policy` dataset has four development cases and six held-out cases, each with a separate answer key frozen before adaptive implementation validation. The cases were agent-authored from the existing contracts and bundled public Cisco corpus, reviewed by their author, and have no independent human review. The key stayed outside implementation work until two development measurements and an implementation freeze. Both paired strict development gates failed; the first held-out run still proceeded, and its failed result is preserved. The exposed set is retained as diagnostic material. [Hashes and provenance](PLAN.md#release-evidence-and-remaining-validation)

Without `--bedrock`, `eval-policy` runs the observable-only `ReferencePolicyModel` and labels the report `offline_reference`. That validates contracts and scoring, not LLM quality. With Bedrock it compares supported outcomes, required evidence, correct abstentions, fallback behavior, reads, latency, reported tokens, and usage coverage for fixed collection and adaptive selection. Both paths share source access and read limits. `--require-quality` rejects outcome, evidence, or abstention failures in the selected execution; a provider fallback cannot substitute for a supported answer. New live policy results are separate from the original eight-case results above. Both v0.2.0 development comparisons and the first held-out comparison failed their paired strict gates. In the latest development run, fixed collection passed full quality on 4/4 cases and adaptive selection on 3/4. On the first held-out run at [source A, `0ccb2fb`](https://github.com/Santhosh2Bhat/sentinelai/tree/0ccb2fbd38969e3f6f1b8b72a04139c9512b48d9), both matched 4/6 outcome labels, while full quality was 4/6 fixed and 3/6 adaptive. All 63 attempts across the three runs reported usage. Fixed collection used fewer calls and had lower median latency; no adaptive advantage or analyst benefit is established. [All three measurements](../../README.md#measured-policy-results)

The held-out key also contains a scope/interpretation defect. One case requires citation of a wrong-SID artifact that the engine correctly removes before exposing tools. Its reachable snapshot and history disagree about the revision active at the event time: the engine treats that as conflicting evidence, while the gold key labels it insufficient. Raw outcomes and evidence failures remain unchanged; the defect is documented separately from model errors. A new local answer-key preflight now blocks `eval-policy --suite holdout` with `invalid_evaluation_oracle` and `c056 / unreachable_required_evidence / p001` before any model call. CI asserts this known failure and runs the development reference gate, rather than reporting a held-out quality pass. [Oracle diagnosis](PLAN.md#first-held-out-oracle-disagreement)

Subsequent general state and claim hardening is evaluated with independently handcrafted unit tests. Source-A live traces do not establish a live pass for those later code changes. The preview replay uses all four latest-development captures, including the adaptive failure, and identifies that source; it does not imply a successful live run of the release head. The UI labels fallbacks as safe stops, separately from completed evidence-quality abstentions.

The separate four-case `--suite validation` run at [frozen source D, `f89701f`](https://github.com/Santhosh2Bhat/sentinelai/tree/f89701ffdad7688925c00ae187c253e4be1db7fc) passed the paired strict Bedrock gate: both paths passed all four outcome, evidence, guidance, and abstention checks with zero fallbacks and no oracle issues. Adaptive used 11 reads, 15 model calls, 37,002 input / 2,779 output tokens, and 8,751.5 ms median case latency. Fixed used 13 reads, four calls, 9,506 / 1,277 tokens, and 3,605.5 ms median latency. All 19 calls reported usage. The two fewer adaptive reads did not establish a quality or overall efficiency advantage; fixed collection remains the measured baseline.

The new live responses each proposed one action. No `proposed_read_count` fields were recorded, so batch handling was tested by unit and reopened-journal tests, not this live comparison. Different cases, clearer source-ID instructions, and an earlier successful baseline diagnostic prevent attribution of the new pass to batch normalization. The cause of the old invalid-tool failures remains unknown. Current local checks pass 217 tests; the development and validation `offline_reference` gates pass 4/4 per strategy. These checks remain separate from hosted CI status and human usefulness.

The validation cases were independently agent-authored and blindly agent-reviewed without consulting old fixtures, engines/reference, or model outputs. The implementation team kept the set sealed until its source freeze. It is a small synthetic set with no human review or representative validation and is no longer fresh after its first execution. [Provenance and hashes](PLAN.md#v021-validation-provenance-and-results) · [Live comparison](../../README.md#v021-validation-result)

The public replay retains its four original source-A cases and failure. Source-D validation traces belong to separate release evidence; they preserve the original owner self-test recording and the v0.2.0 scores. The owner later reported in chat that the finding/safe-stop distinction and citations were clear. This is a clarity self-report, separate from observed browser verification or an external analyst pilot.

## 5. Deployment and data

| Where | What runs | Data |
|---|---|---|
| **Local today** | Python CLI, evaluators, FastAPI checklist and review endpoints, and both screens. | API uploads and reviews remain request-local. Adaptive CLI runs retain scoped state in their explicitly selected private journals. |
| **Optional Bedrock investigation** | The CLI invokes Opus 5.5 by default from `us-east-1`. The US inference profile is the default; `--inference-scope global` selects the global profile for accounts approved for it. Haiku 4.5 requires explicit model selection. AWS IAM controls access and the account pays for inference. | Use only bundled synthetic evidence for the global demo and evaluation. US scope routes within supported US Regions; global scope can process model input and output in supported AWS commercial Regions worldwide. [AWS routing documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html) |
| **Local Docker demo** | The Docker recipe packages the dashboard, API, and offline rules CLI. A health check serves the bundled sample, and the launch command publishes to host loopback. | Local imports and bundled synthetic cases. |
| **Static portfolio demo** | A GitHub Pages-compatible build serves the checklist dashboard and `/investigation.html` replay. | Bundled synthetic results and recorded traces; recording provenance identifies Bedrock, scripted, or pending capture. Feedback starts blank and downloads only after a reviewer chooses an assessment. No live inference or feedback submission runs on the page. |

Earlier hosted CI verified the tests, offline evaluations, Docker image, and normalized and native container samples. The [current CI workflow](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml) runs the full suite and the temporary-copy regression drill; the v0.1 hosted CI record contains 105 passing tests. The v0.2.0 engineering validation passed 205 tests, all prior offline gates, and the development `offline_reference` evaluation at 4/4 for each strategy. [Hosted CI at `60ae8c5`](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50365814828) also passed 205 tests, offline gates, the deliberate regression drill, Docker build, and container samples. [The new Pages deployment](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50366046208) succeeded, and all nine public files matched the reviewed build by HTTP status and SHA-256. These engineering checks remain separate from Bedrock quality and visual interaction. The public synthetic demo was deployed through GitHub Pages. The demo account denied the US Haiku profile and a minimal global Fable 5.2 probe. A global Opus 5.5 probe and the historical eight-case comparison succeeded without changing IAM; the original workflow’s live comparison is reported separately above. Opus is the strongest appropriate model verified for this account, and its demos require `--inference-scope global` explicitly. Node VM checks exercise the new page behavior; actual visual browser verification remains pending. The external analyst pilot also remains pending. The [180-second annotated CLI composition](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-3min.mp4) uses captured offline outputs and a scripted review; it supplies no browser or user-feedback evidence. Its [capture evidence](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-evidence.zip) includes source hashes and command exit codes. [Container CI evidence](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237472264) · [Earlier Pages deployment](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548) · [Public demo](https://santhosh2bhat.github.io/sentinelai/)

The deployment drill moved from `d7006d3` to the earlier `fcc1ee9` release and restored `d7006d3`. Both deployments succeeded. The live HTML, CSS, JavaScript, and synthetic report returned HTTP 200 and matched the reviewed build by SHA-256 after restoration. [Rollback job](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237591016/job/154944281721) · [Restore job](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548/job/154944605316)

A future team deployment would need a trusted export or collection path, authenticated access, isolation between sources or tenants, and agreed retention. At higher volumes an index on the connection identity can replace scans over a small import. A pilot can establish whether those changes are needed.

## 6. How to explain it in an interview

> Cisco FTD generates the alert. SentinelAI selects that intrusion event from a Cisco export, reads its Snort 3 Inline Result, and correlates the matching connection evidence. I built and evaluated the deterministic baseline before adding an optional Bedrock agent so I could measure whether the agent improves the analyst's next check or handoff.

Prepare for **“How can the intrusion say Would drop when the connection says Allow?”** Follow both source references in the example and explain what each record can establish. The [phase plan](PLAN.md) covers the next milestones, and the [question bank](INTERVIEW.md) has follow-up questions.
