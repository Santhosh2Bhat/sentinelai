# SentinelAI interview question bank

Use the answer notes to check your understanding. In an interview, give the short answer first, then point to a case, code path, or measurement. Sections 1 through 3 cover the runnable baseline. Sections 4 through 7 cover the model boundary, evaluation, deployment, and demo.

## 1. Start with the product

| Question | What a strong answer should cover |
|---|---|
| What problem did you pick? | A firewall analyst has to interpret an intrusion event, find related connection evidence, and write a handoff. SentinelAI prepares that handoff with references the analyst can verify. |
| Who generates the alert? | The Cisco FTD device runs Snort 3 and generates the intrusion event. FMC exposes the event for investigation. SentinelAI imports normalized records or supported FTD syslog and reports what the evidence supports. |
| Who is the first user? | A firewall or platform analyst reviewing an intrusion event alongside connection records. Show how they find an event by ID or SID and choose one intrusion to investigate. |
| Why Cisco FTD first? | The workflow has a documented distinction between Snort 3 Inline Results and FMC connection actions, and a documented identity to link the records. Synthetic data lets anyone run the same cases. |
| What did you choose to build first? | A deterministic investigation. It establishes the evidence contract and provides a baseline before measuring the model. |
| What value could be measured? | Time to a handoff an analyst would use, how much they edit, how often conclusions are supported, and repeat use. Describe who reviewed what and how many cases. |

## 2. Explain the network and the record

| Question | What a strong answer should cover |
|---|---|
| What's the difference between a packet and a connection? | A packet is one unit of traffic. A connection can contain many packets. A decision about the matching packet has a different scope from a decision about the connection. |
| What is a five-tuple? | Source IP and port, destination IP and port, and transport protocol. These fields help describe the traffic. Distinct connections can reuse the same values. |
| What is a SID? | A Snort rule identifier. It helps locate events for a signature. Each matching event still has its own evidence ID and may belong to a different connection. |
| What's the difference between `Drop` and `Block`? | In the FMC 7.2+ Snort 3 Inline Result labels, `Drop` concerns the triggering packet. `Block` concerns the triggering and subsequent packets. Show `ftd-drop` and `ftd-block`. |
| What does `Partial Block` establish? | The connection was blocked, with the possibility that the triggering packet had already passed. |
| What does `Reject` establish? | Snort rejected the matching packet and blocked further traffic. In `ftd-reject`, the matching end independently records `Block with reset`. |
| What do `Would drop`, `Would block`, and `Would reject` establish? | They record actions the rule would have taken. Preserve that hypothetical scope and check other evidence to determine the logged connection action. |
| Why can `Would drop` and `Allow` be in the same report? | The first is the Snort intrusion's hypothetical action. The second is supported by a matching connection end record. Show `r001` and its matching end in the synthetic example. |
| How can a dropped packet appear on an allowed connection? | `Drop` concerns one packet, while the correlated `Allow` reports a connection action. Cite the finding at each scope and avoid inferring application delivery. |
| Why use the connection end? | The start records initial context. End records report the connection action when available. Show why a start with `Allow` still leaves the final connection action unknown if the end is absent. |
| What if two ends disagree? | Return a needs-review finding, cite the conflicting evidence, and ask the analyst to verify the source. Choosing the latest record alone would hide the conflict. |
| What does `Alert` establish? | Snort recorded a match. The analyst still needs evidence for packet enforcement, connection action, and incident disposition. |
| Does a detection prove a machine was compromised? | A signature match is an observation. The recorded action is another observation. Host compromise needs independent evidence. |

Cisco documents the [Inline Result labels and their version boundary](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/snort3/snort3-custom-policies/intrusion-policies/t_editing_snort_3_intrusion_policies.html) and the [connection action and reason fields](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/720/management-center-admin-72/events-connection-secint.html).

## 3. Walk through the code and its boundaries

| Question | What a strong answer should cover |
|---|---|
| Walk me from file to report. | [records.py](../../sentinelai/records.py) validates an import and assigns IDs. [triage.py](../../sentinelai/triage.py) selects the intrusion, correlates the connection records, and returns separate findings. The CLI prints the report. |
| Can I import a raw syslog file or FMC CSV? | Select `ftd-syslog` for `%FTD` security-event messages `430001` through `430003` with an ISO sender timestamp and timezone. The importer keeps their source line numbers. FMC CSV, legacy timestamps, and collector-prefixed rows are outside the supported formats. |
| Why JSON Lines? | Each line contains one record and can be traced back to a source line. It also lends itself to streaming when input sizes grow. |
| What happens to malformed input? | The importer rejects the batch with a source location and field where possible. This keeps partially parsed inputs from quietly losing evidence. |
| Why have record IDs and a connection identity? | `r001` identifies one record within an import and resolves to its source position. Several records can share the identity of a connection. |
| How do you match records? | Match all four Cisco fields within the import: device UUID, first packet time, connection instance ID, and connection counter. The instance and counter alone are insufficient. [Cisco field definitions](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html) |
| Why use `first_packet_time` and `timestamp`? | `FirstPacketSecond` is part of Cisco's connection identity. The native syslog header gives the sender timestamp used for the timeline and intrusion selection window. Normalize timezone offsets when comparing. |
| What if you have the same ports and three matching identity fields? | Keep the connection action unknown until the full key matches. Similar traffic attributes cannot establish the identity of the connection. |
| Why isn't the reason a substitute for the action? | The reason explains the logged context when present. Interpret the selected Inline Result and the connection end action from their own fields. Missing metadata should stay visible. |
| How do you handle late or out-of-order records? | Correlation operates on the current import. A future streaming system would need a late arrival policy and visible updates when conclusions change. |
| How do you handle duplicate records? | The timeline keeps the first copy of an identical normalized record and counts later copies. Different end actions still get separate evidence IDs. |
| How do you decide if an evidence reference is useful? | It should resolve to the original record and support the claim at the same scope. A connection start can exist and still be insufficient for a final connection claim. |

## 4. Be ready to defend the AI boundary

| Question | What a strong answer should cover |
|---|---|
| Where does the LLM enter the workflow? | Python determines the event findings first. The original v0.1 LangGraph workflow selects one lookup and drafts a next check. The new policy investigator starts from a normalized event, then uses an explicit Python loop to choose policy/history/guidance reads and propose an outcome that Python verifies. |
| Why would an agent help? | A policy read can reveal that the next useful step is history, another revision, or guidance. The new experiment measures whether those read-dependent choices save evidence reads or improve supported answers against a fixed collector. The original v0.1 comparison found no quality gain for model-selected lookup. The new measured runs also establish no adaptive advantage; fixed collection is the current measured policy baseline. Human impact remains unmeasured. |
| Why keep the findings in Python? | The typed evidence and deterministic rules decide what the records support. A language model may improve the handoff while the application keeps facts anchored to validated records. |
| What tools does the agent have? | The new policy loop reads typed policy snapshots and deployment histories or searches release-matched Cisco guidance. The event is preloaded, and the catalog exposes IDs, kinds, and revision identifiers only. Four reads and five model calls including finish bound the run. The original LangGraph workflow retains its one-lookup/two-call limit. |
| What makes the new loop adaptive? | The model chooses its next read after observing earlier tool results. It receives no precomputed route or hidden policy values in catalog metadata. A fixed collector uses the same sources and read budget before one drafting call. |
| What happens if the model proposes several reads at once? | In v0.2.1, validate all two to four proposals, execute only the first, and discard the rest. The next decision gets a fresh observation. Mixed finish/read, duplicate, malformed, and other invalid batches fail before a read executes. Four reads and five model calls still bound the run; only a valid batch records `proposed_read_count`. |
| Why distinguish source and observation IDs? | `r...`, `p...`, `d...`, and guidance IDs identify event, policy, history, and passage sources. `o...` identifies a row in the observation transcript and cannot substitute for a source citation. |
| What does the local verifier check? | Exact device/SID scope, snapshot validity, the revision active in history at the relevant time, release guidance, citation support, and the most specific supported outcome. Missing, stale, unavailable, or contradictory evidence must stay visible. Plausible policy consistency cannot prove delivery or root cause. |
| Where does retrieval help? | Connection lookup uses exact fields. Release-filtered keyword retrieval finds relevant Cisco passages for a next check. An optional offline hybrid evaluation measures what embeddings add on the same labeled queries. |
| Why add MCP? | A separate local client can discover and call the same case-scoped evidence lookup over stdio. It can read a cited record and verify that an out-of-case ID is rejected. |
| Is the new investigator built with LangGraph? | No. The original bounded handoff uses LangGraph and a lookup-boundary checkpoint. The adaptive policy investigator uses a small explicit Python state loop, a typed verifier, and a separate durable journal. Explain the implemented state transitions and budgets rather than claiming a framework it does not use. |
| How does a policy run survive interruption? | A private SQLite journal stores selected tool actions, state, and write-ahead provider attempts, guarded by input fingerprints and compare-and-swap leases. `--resume` returns a completed result from cache or continues a permitted interrupted run. Status inspection returns metadata only. Fingerprint `adaptive-2` rejects old `adaptive-1` journals; start a new journal rather than claiming migration. |
| What happens if a provider call may have completed before a crash? | Block ordinary resume. An operator must reconcile the uncertain request with `recover-policy-run --acknowledge-possible-repeat --note ...`, then explicitly resume. Repeating may incur another charge. The journal cannot promise exactly-once provider execution. |
| How can a log field mislead a model? | A string in an input record can look like an instruction. Treat log text as data, give the model scoped lookups, and enforce permissions and source checks in code. |
| What if the model times out or emits invalid output? | Use the deterministic report for the same input and capture the failure in the trace. The analyst still receives the validated findings. |
| Why choose Opus 5.5? | It is the strongest appropriate model verified for the demo account’s approved global profile; a Fable probe was denied. That access result is distinct from recommendation quality. Use a cheaper model only through explicit selection, then compare the same cases, calls, latency, and usage. |
| Why keep AI limited? | The earlier Opus workflow scored 4/8 next checks in both paths because code restricted valid choices. A larger model did not repair that contract. Fix the workflow, rerun frozen labels, and retain rules as the default until human usefulness is established. |
| Why no effectful autonomy? | This is an evidence investigation. Both workflows use read-only tools, Python validates supported outputs, and neither can deploy or write firewall policy. Unknown evidence and provider failures remain visible for review. |
| Can a model interpret policy without guidance? | Policy and inspection-mode interpretations require retrieved guidance for the selected release and local citation checks. Policy snapshots establish recorded configuration; guidance supports its interpretation. An observation about missing or contradictory metadata can still abstain without inventing policy semantics. The original workflow also rejects guidance-required record lookups before drafting, including checkpoint restores. |
| What if the rules version wins? | Ship the rules default and show the measured differences in quality, time, and cost. |

## 5. Know how you will measure it

| Question | What a strong answer should cover |
|---|---|
| What is an eval in this project? | An input, a known expected result, and a scorer. Compare the report against expectations for both intrusion and connection evidence. |
| How did you create the answer key? | Use Cisco’s documented semantics and separate labels from investigator inputs. The original eight-case audit was agent-authored, frozen before execution, found a bug, and became regression coverage. The new policy dataset has four development and six held-out cases authored and reviewed by an agent before implementation validation. The new held-out run followed two development measurements and a source freeze, although both strict development gates had failed. One exposed key requires a wrong-SID citation that scoped tools cannot expose and has a revision-conflict label ambiguity. Preserve its original scores and frozen labels. Neither set has independent human review or representative validation. |
| What does 16/16 establish? | The baseline agrees with the expectations for the 16 bundled synthetic inputs. Generalization to other environments needs separately labeled representative inputs. |
| What did the other evaluations measure? | Rules score 8/8 findings, evidence, and next checks on each of two synthetic investigation suites. The audit first scored 7/8 next checks, then 8/8 after a request-scope fix with unchanged labels. The keyword retriever passed all 12 labeled queries, including 4 correct abstentions. Report each denominator and explain what the scorer checked. |
| What did the v0.1 live comparison establish? | Both original eight-case suites passed: each Claude path matched 8/8 findings, evidence, and next checks per suite, with 4/4 and 6/6 correct assisted checks and 4/4 and 2/2 correct deferrals. All 30 calls reported usage; unsupported assisted citations were zero. Selected lookup doubled calls and roughly doubled median latency without improving these known synthetic scores. Those results do not score the new adaptive policy loop. |
| Does an offline policy evaluation measure Claude quality? | No. Default `eval-policy` uses the observable-only `ReferencePolicyModel` and reports `offline_reference`. It checks contracts and scoring. Use `--bedrock` for metered model execution, and report supported outcomes, evidence, abstentions, reads, usage coverage, tokens, and latency against the paired fixed collector. |
| What did the v0.2.0 policy experiment establish? | All three paired strict live runs failed. First development full quality was fixed 3/4 and adaptive 4/4; latest development was fixed 4/4 and adaptive 3/4. The first held-out run at source `0ccb2fb` matched 4/6 outcome labels for both, but full quality was fixed 4/6 versus adaptive 3/6. All 63 calls reported usage. Fixed used fewer calls and lower median latency; adaptive is experimental. These captures do not validate later state/claim hardening. |
| What did the v0.2.0 engineering checks establish? | Local checks and [hosted CI](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50365814828) passed 205 tests and prior offline gates. The development `offline_reference` controller scored 4/4 for both strategies. Tests assert that the defective held-out oracle blocks before inference. Hosted CI also built Docker and checked container samples. This supplies no live-quality pass for code hardened after source A or human usefulness evidence. |
| What did the separate v0.2.1 validation establish? | At frozen source D `f89701f`, both paths passed all four strict cases with zero fallbacks. Adaptive used 11 reads and 15 calls, versus fixed 13 reads and four calls. All 19 calls reported usage. Adaptive used more tokens and had 8,751.5 ms median latency versus 3,605.5 ms. Keep fixed as the measured baseline; there is no demonstrated adaptive quality advantage. |
| Does that pass prove batch handling fixed the old invalid calls? | No. Every new live response proposed one action, so batch selection was not exercised. Local tests cover it, including reopened SQLite recovery. The cases and source-ID instructions changed, and a separate baseline diagnostic had already succeeded. The exact old failure cause is unknown. A provider parallel-call flag was rejected before inference and not shipped. |
| How was the new validation set kept separate? | An independent authoring agent and blind reviewing agent used only permitted contracts and public guidance, without reading old cases, engine/reference, or model outputs. The implementation team kept the four cases and key sealed until source freeze. First execution exposed them; later runs are regression or diagnostic evidence. No human review or representative accuracy is claimed. |
| What did the v0.2.1 local checks establish? | 217 tests passed, including full batch validation and reopening the saved selected read without repeat inference or usage. Development and validation `offline_reference` gates pass 4/4 for both strategies. Hosted CI is tracked separately; the public replay still shows the four original source-A cases, including the failure. |
| What if the answer key is defective? | Preserve the frozen labels and raw first-pass scores, then document the defect separately. In `c056`, the key required a wrong-SID artifact removed by the scope filter and treated an active-revision disagreement as insufficient while both models and the verifier called it conflicting. Do not weaken scope or relabel the case to raise the score. The new oracle preflight blocks that suite as `invalid_evaluation_oracle` before model calls; CI asserts the known block rather than a strict held-out pass. Clarify the contract and build separately reviewed future evaluation material. |
| How do you reduce leakage? | Keep the gold labels in the scorer. Freeze new cases before tuning. Keep related variants together when splitting development and holdout cases. |
| Does a valid evidence ID prove the claim is correct? | Resolve the ID and check whether the record supports the exact claim. The end action needs a matching end record. |
| How do you measure unsupported claims? | Count factual statements without matching evidence, including claims that overstate scope or certainty. Show an example and its reviewer note. |
| What matters besides overall accuracy? | Count false claims about enforcement and correct abstentions separately. A false block can mislead an analyst even when overall accuracy looks high. |
| How would you compare fixed collection and adaptive reads fairly? | Use the same preloaded event, artifact catalog and sources, guidance, verifier, read budget, and frozen labels. Fixed collection gets one drafting call; the agent pays for its decisions within five calls. Report call/read counts, usage, latency, abstention, and supported outcomes, including a collector win. Measure human edits separately. |
| How do you measure user impact? | Give a consenting reviewer comparable cases with and without the tool, compare time to an acceptable handoff, capture corrections, and ask whether they would use the tool again. State the sample size. |
| How do you catch a regression? | CI gates findings, evidence, and next checks for both suites. A temporary-copy mutation deliberately reduces next checks to 7/8 while findings/evidence stay 8/8; evaluation must exit 1, then exit 0 at 8/8 after restoration. The optional live `--require-quality` gate also rejects actionable fallbacks and incorrect deferrals. |

## 6. Discuss deployment and scale

| Question | What a strong answer should cover |
|---|---|
| Why can the static demo run free? | It renders bundled synthetic results and recorded investigations in the browser, including tool cards, citations, usage, and paired results where captured. Playback makes no live model calls. CLI Claude investigations are billed separately through Bedrock. The replay’s chosen feedback downloads locally and is not submitted to a server. |
| What does GitHub Pages run? | It serves static files. FastAPI needs a Python host or a local run. Make the distinction clear when sharing the demo. |
| What changes for private company logs? | Confirm approval and audience, authenticate users, scope access, minimize retained data, and keep the evidence contained in the team's deployment. |
| Why start with file import? | Analysts can review one known export before committing to an integration that needs credentials, normalization, and ownership. |
| How would you handle millions of records? | Stream ingestion, partition by source or tenant, index the connection identity and time, and limit lookups. Measure memory, queue depth, and latency under representative load. |
| What would you monitor? | Parse failures, unknown/conflicting outcomes, rejected scope/revision/citations, fallbacks, model timeouts, uncertain attempts, and reviewer corrections. Report calls with usage separately from total attempts. The original API benchmark and `--trace-only` remain available; policy journals add metadata inspection and explicit recovery. |
| What does production readiness mean here? | Controlled data access and retention, reliable deployments, monitored operations, regression checks, and feedback on representative inputs. State what the portfolio release demonstrates. |

## 7. Rehearse the January story

| Question | What a strong answer should cover |
|---|---|
| Why should this project count as senior work? | Connect your firewall experience to a concrete workflow. Show the contract for evidence, a difficult failure, the measurement, and your decision. |
| What would you build differently? | Pick an actual limitation you observed. Explain the next experiment, what it costs, and how you would decide. |
| What did a user teach you? | The owner reported in chat that the supported-finding/safe-stop distinction and citations were clear on the historical replay. This is one owner clarity self-report, with no observed session, timing, edit counts, or feedback JSON received. No external analyst observations have been recorded. The audit-discovered request-scope bug came from synthetic evaluation. Use the pilot protocol in the phase plan to collect actual corrections, timing, and repeat use. |
| What’s your strongest demo? | Open the replay’s latest-development source-A captures, including the adaptive failure. Distinguish a fallback safe stop from completed abstention, then inspect tools, citations, usage, and the stronger fixed baseline. Choose and download your own feedback. Label the recording as playback and the choice as a self-test. Visual browser verification and external human feedback remain pending. Show the CLI separately for a live run and its journal. |

### Two resume bullets to adapt

- Built a Cisco FTD evidence-verification workflow with typed Python contracts, FastAPI, Docker, and downloadable review handoffs; passed 16/16 synthetic triage cases and both eight-case investigation suites, and repaired an audit-discovered recommendation failure from 7/8 to 8/8 with unchanged labels.
- Built a bounded adaptive Bedrock policy experiment and paired fixed collector with event-time revision/citation checks and an explicitly recoverable SQLite journal; preserved failed synthetic live gates and a diagnosed answer-key scope defect, and retained fixed collection as the measured baseline. A separate 120-request synthetic API benchmark at eight concurrent requests measured 261.43 requests/second and 37.87 ms p95 on a local Mac, with zero failed responses and successful recovery after oversized-input rejection.

Use the word synthetic and the hardware context when discussing these measurements. Add analyst-impact claims only after an observed pilot.

### A 30 second answer to practice

> When Snort flags traffic, a firewall analyst needs to know what was recorded for the triggering packet and for the connection. I built SentinelAI to read Cisco FTD exports, correlate records with the documented connection identity, and cite the sources for those separate findings. An analyst can revise the suggested next check and download the decision alongside the original report. The rules baseline shows where missing or conflicting evidence limits what I can conclude.

### Three-minute walkthrough

The [video](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-3min.mp4) is a 180-second annotated CLI composition made from actual captured offline outputs, with English captions and a scripted review, without audio narration. It is not a browser recording or a user pilot. The [release evidence archive](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-evidence.zip) supplies the capture transcript, source hashes, and reproducible composition helpers. The table below is the original v0.1 live-dashboard rehearsal script. The new `/investigation.html` page supplies a separate stepped replay; identify the recording source before showing it, then demonstrate the blank assessment and local feedback download without presenting a scripted choice as user feedback.

Before the interview, start the [local dashboard](../../README.md#run-the-investigation-screen-and-api-locally) and keep a terminal open in the project directory. The walkthrough uses the bundled synthetic data and runs offline.

| Time | What to show and say |
|---|---|
| 0:00–0:35 | State the problem. Run the sample and open **Branch A Prevention**. Explain that the checklist expected `Block` and `blocked`, while the intrusion says `Would Block` and the matching end says `Allow`. Open `r001` and `r002` as you explain which record supports each finding. |
| 0:35–1:10 | Select **Pilot Detection** and show its end evidence, `r004`, logged after the intrusion selection window. Select **Branch B Prevention** and show why the absence of a matching intrusion yields an inconclusive case. |
| 1:10–1:55 | Return to **Branch A Prevention**. In **Review handoff**, enter `analyst-demo`, choose **Edit**, and write `Confirm the deployed inspection mode and effective Snort rule action for this device.` Download the review and source report. Point to the preserved findings and the SHA-256 that identifies the source report. |
| 1:55–2:25 | Run the native syslog command below. Show the `Block` intrusion on line 2 and the blocked end on line 3. Explain why the `Allow` start on line 1 is initial context. |
| 2:25–3:00 | Run `python3 -m sentinelai eval` and the investigation evaluator with `--suite regression` and `--suite audit`. State 16/16 triage and 8/8 findings, evidence, and next checks per investigation suite as synthetic regression results. Mention the audit’s 7/8 to 8/8 request-scope repair. Explain that the optional Claude comparison measures whether model-selected retrieval earns an extra call, with findings and citation validation enforced in Python. |

```bash
python3 -m sentinelai triage --input-format ftd-syslog \
  --file examples/ftd-syslog.log --alert r002
```

If the dashboard is unavailable, walk through the [synthetic checklist and CLI review](../../README.md#review-a-handoff) in the terminal. The [phase plan](PLAN.md) records the current evidence and remaining validation.
