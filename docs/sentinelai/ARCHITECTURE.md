# SentinelAI architecture and workflow

SentinelAI helps a security analyst review one Cisco Secure Firewall Threat Defense (FTD) intrusion event. It shows the Snort 3 Inline Result and the associated connection end action as separate findings. The handoff cites each source record, identifies gaps, and suggests a next check.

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
    VERIFY -.-> AGENT[Optional LangGraph CLI agent]
    AGENT -.-> MODEL[Claude on AWS Bedrock]
    MODEL -.-> CHECK[Validate suggestions and evidence references]
    CHECK -.-> REVIEW
```

The solid path shows the rules workflow. The CLI supports manual triage, bundled cases, and saved checklists. The local FastAPI endpoint runs a checklist against a submitted export using the same Python core as the CLI. The local screen uses that endpoint to review a bundled or user-supplied run. The dotted path shows the optional CLI investigation.

| Component | Responsibility | Status |
|---|---|---|
| **Cisco FTD and FMC** | FTD inspects traffic and generates events. FMC, the Firewall Management Center, exposes the intrusion and connection records an analyst reviews. | Source semantics. Import normalized JSON or supported FTD security-event syslog. The bundled examples are synthetic. |
| **Parser** | Maps supported FTD syslog fields to the normalized record contract and validates records with Pydantic. Accepts JSON objects, arrays, and JSON Lines. Each record gets a batch-local ID and a source position. | [Record validation](../../sentinelai/records.py) · [FTD syslog parser](../../sentinelai/ftd_syslog.py) |
| **Correlation** | Finds connection records for a selected intrusion event by its exact four-field identity. | Implemented in [triage.py](../../sentinelai/triage.py). |
| **Assessment** | Interprets the Inline Result and recorded connection action separately. Returns evidence and a next check in a typed report. | Implemented in [triage.py](../../sentinelai/triage.py). |
| **Policy check and checklist** | Compare expected outcomes with observed evidence. A checklist selects each intrusion by device UUID, signature ID, and test window. | Implemented in [policy.py](../../sentinelai/policy.py) and [checklist.py](../../sentinelai/checklist.py). |
| **Interface** | The CLI lists records, runs triage or a checklist, and prints text or JSON. The local screen submits checklist runs and lets an analyst approve, edit, or reject a recommendation. It downloads the source report and a decision bound to the report's exact bytes by SHA-256. | [CLI](../../sentinelai/__main__.py) · [Local API](../../sentinelai/api.py) · [Investigation screen](../../sentinelai/web/index.html) · [Shared review validator](../../sentinelai/review.py) |
| **Agent** | Defaults to Claude Opus 5.5 on AWS Bedrock and one read-only lookup to select a next check with citations. Haiku 4.5 remains an explicit budget or historical option. | [Investigation workflow](../../sentinelai/investigation.py) · [Bedrock adapter](../../sentinelai/bedrock_model.py) |
| **MCP** | A local stdio client reads normalized evidence from one case selected at startup. The same scope check applies to the agent and the MCP tool. | [Server](../../sentinelai/mcp_server.py) and [shared case lookup](../../sentinelai/case_evidence.py). |
| **Evaluator** | Scores rules findings and citations, guidance retrieval, and the fixed-lookup and model-selected investigation paths against separate answer keys. | [Rules evaluation](../../sentinelai/cases.py) · [Guidance evaluation](../../sentinelai/guidance.py) · [Investigation evaluation](../../sentinelai/investigation_eval.py) |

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

The LangGraph workflow starts from a selected checklist result. Its Bedrock requests include verified comparison fields and permitted evidence IDs. A lookup can add a record type or a public Cisco passage. The local report retains the case label and source locations. The exact timestamps stay in the source records. Python owns the baseline result, and the graph records each step's status and elapsed time.

The default `--model opus-5.5` uses `us.anthropic.claude-opus-5-5`; explicit global scope uses `global.anthropic.claude-opus-5-5`. Opus uses adaptive thinking at medium effort with a 4,096-token output cap including reasoning. Its lookup call uses automatic tool choice, and its handoff uses native JSON schema output. The adapter allows 120 seconds for a response and disables SDK retries. `--model haiku-4.5` retains the existing dated Haiku profiles for budget comparisons. Reproducing historical measurements also requires their workflow commit and dependencies. [AWS Opus 5.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-5.html)

1. Passing cases, cases without evidence, ambiguous intrusion selection, and conflicting requested end actions return a rules handoff with zero model calls. On an actionable case, the model-selected path requests one of two tools. It can look up Cisco guidance for the selected FMC release or read verified details from one cited record. In the fixed-lookup path, Python chooses the lookup from the case facts.
2. Application code validates the request, then returns scoped evidence or guidance. The graph stops if the request fails or the search finds no supported guidance.
3. The drafting call selects a next check and supplies citation IDs. The model-selected path reaches this call after tool selection, while the fixed-lookup path makes this one model call after a successful lookup. A typed local candidate binds an evidence-collection or source-field review check to the exact cited records that support it. Without retrieved guidance, the schema allows only that candidate and its supporting evidence IDs. A policy or inspection-mode recommendation requires release-matched retrieved guidance. Verified facts carry `requires_guidance`; choosing `read_evidence` for such a case stops with `guidance_required` before drafting. The same guard checks a restored lookup. Application code validates the selection and citation support, then presents approved wording alongside the rules report.
4. If the model is unavailable or returns an invalid suggestion, the application returns the baseline report. Refusals, rejected completions, and token-limit responses discard the partial answer. The workflow never automatically downgrades the model. A human reviews the result in either path.

The experiment asks whether adaptive checks or a clearer handoff save an analyst time. Application code owns the findings from the logs. Log text is treated as data, and the agent's tools are limited to read-only lookups. Native schema output still passes the same strict local handoff and evidence validation. The CLI can save a local SQLite checkpoint after a successful lookup and resume at drafting with matching inputs, model, and inference scope. Workflow fingerprint version 2 rejects checkpoints from the earlier handoff flow. A redacted trace reports step timing, model attempts, and provider-reported token usage. Signature and reason free text are excluded from model inputs and tool results; audit canaries verify that boundary. [Checkpoint and trace commands](../../README.md#investigate-a-case-with-claude-on-aws-bedrock)

## 4. How it is evaluated

```mermaid
flowchart LR
    CASES[Synthetic cases based on documented semantics] --> BASE[Rules baseline]
    CASES -.-> AI[Optional Claude investigation]
    BASE --> SCORE[Compare with the separate answer key]
    AI -.-> SCORE
    SCORE --> RESULTS[Case results and failure analysis]
```

The current baseline passes all 16 bundled synthetic cases. The scorer checks the reported Inline Result, connection outcome and reason, selected and related record IDs, citations, and duplicate count. Cases cover hypothetical and enforced IPS actions, missing or conflicting end evidence, and near matches on the connection key. [Cases](../../sentinelai/fixtures/cases.json) · [Answer key](../../sentinelai/fixtures/answers.json)

The investigation evaluator selects `--suite regression` (default) or `--suite audit`, each with eight synthetic checklist cases and a separate answer key. The audit cases were separately agent-authored, with hashes frozen before the first run. They found a request-scope bug: rules next checks scored 7/8 before repair and 8/8 afterward, while findings and evidence remained 8/8. These repaired cases are now regression coverage, without external human review. [Provenance and hashes](PLAN.md#release-evidence-and-remaining-validation)

The CLI always gates rules findings, evidence, and next checks. Assisted results must preserve those findings and have supported citations. `--require-quality` requires `--bedrock` and also requires correct supported assistance for every actionable case and correct abstention on each labeled deferral. A fallback on an actionable case cannot satisfy that stricter gate. The report includes suite, dataset and answer-key hashes, per-case timing, usage coverage, and traces. The final strict global Opus runs passed both suites: each path scored 8/8 findings, evidence, and next checks per suite, with zero unsupported assisted citations. Regression assistance scored 4/4 with 4/4 correct deferrals; audit assistance scored 6/6 with 2/2 correct deferrals. All 30 calls reported usage. Model-selected lookup doubled calls without improving these synthetic scores. [Current live usage and latency](../../README.md#current-workflow-comparison)

The earlier global Opus workflow at `da8c9d7` scored 4/8 next checks in both Claude paths, including two rules fallbacks each, and 2/6 assisted next checks. It restricted four incomplete or conflicting cases to generic record review. The still earlier Haiku workflow at `293c7df` scored 4/8 and 6/8 including fallbacks, and 2/6 and 0/2 assisted next checks. The model change alone did not fix that workflow. Current code adds supported local candidates, request-scoped recommendations, and explicit deferral. Historical numbers and workflow links remain in the [README](../../README.md#historical-opus-55-comparison-at-da8c9d7); choosing an old model on new code does not reproduce them. Analyst usefulness remains unmeasured.

The CI regression drill changes one next-check return in a temporary package copy. Evaluation must fail at 7/8 next checks with findings and evidence still 8/8, then pass at 8/8 when the original file is restored. The real checkout remains unchanged.

Release-filtered keyword retrieval passes all 12 labeled queries, with the full requested passages found for all eight answerable queries and four correct abstentions. The optional offline hybrid comparison uses the same cases. [Guidance evaluation](../../README.md#retrieve-cisco-guidance)

## 5. Deployment and data

| Where | What runs | Data |
|---|---|---|
| **Local today** | Python CLI, evaluators, FastAPI checklist and review endpoints, and the investigation screen. | Run the bundled sample or submit normalized JSON or supported FTD syslog. The API returns reports and reviews without retaining uploads or run history. |
| **Optional Bedrock investigation** | The CLI invokes Opus 5.5 by default from `us-east-1`. The US inference profile is the default; `--inference-scope global` selects the global profile for accounts approved for it. Haiku 4.5 requires explicit model selection. AWS IAM controls access and the account pays for inference. | Use only bundled synthetic evidence for the global demo and evaluation. US scope routes within supported US Regions; global scope can process model input and output in supported AWS commercial Regions worldwide. [AWS routing documentation](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html) |
| **Local Docker demo** | The Docker recipe packages the dashboard, API, and offline rules CLI. A health check serves the bundled sample, and the launch command publishes to host loopback. | Local imports and bundled synthetic cases. |
| **Static portfolio demo** | A GitHub Pages-compatible build reuses the dashboard and loads a precomputed report. | The bundled synthetic checklist and its cited records. |

Earlier hosted CI verified the tests, offline evaluations, Docker image, and normalized and native container samples. The [current CI workflow](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml) runs the full suite and the temporary-copy regression drill; all 104 tests passed locally. The public synthetic demo was deployed through GitHub Pages. The demo account denied the US Haiku profile and a minimal global Fable 5.2 probe. A global Opus 5.5 probe and the historical eight-case comparison succeeded without changing IAM; the current workflow’s live comparison is reported separately above. Opus is the strongest appropriate model verified for this account, and its demos require `--inference-scope global` explicitly. Manual browser interaction remains pending, with zero browser-runtime passes recorded. The external analyst pilot also remains pending. The [180-second annotated CLI composition](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-3min.mp4) uses captured offline outputs and a scripted review; it supplies no browser or user-feedback evidence. Its [capture evidence](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-evidence.zip) includes source hashes and command exit codes. [Container CI evidence](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237472264) · [Earlier Pages deployment](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548) · [Public demo](https://santhosh2bhat.github.io/sentinelai/)

The deployment drill moved from `d7006d3` to the earlier `fcc1ee9` release and restored `d7006d3`. Both deployments succeeded. The live HTML, CSS, JavaScript, and synthetic report returned HTTP 200 and matched the reviewed build by SHA-256 after restoration. [Rollback job](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237591016/job/154944281721) · [Restore job](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50238096548/job/154944605316)

A future team deployment would need a trusted export or collection path, authenticated access, isolation between sources or tenants, and agreed retention. At higher volumes an index on the connection identity can replace scans over a small import. A pilot can establish whether those changes are needed.

## 6. How to explain it in an interview

> Cisco FTD generates the alert. SentinelAI selects that intrusion event from a Cisco export, reads its Snort 3 Inline Result, and correlates the matching connection evidence. I built and evaluated the deterministic baseline before adding an optional Bedrock agent so I could measure whether the agent improves the analyst's next check or handoff.

Prepare for **“How can the intrusion say Would drop when the connection says Allow?”** Follow both source references in the example and explain what each record can establish. The [phase plan](PLAN.md) covers the next milestones, and the [question bank](INTERVIEW.md) has follow-up questions.
