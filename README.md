# SentinelAI

SentinelAI checks Cisco Secure Firewall Threat Defense (FTD) events against expected behavior. It reports the Snort 3 result and matching connection action with source evidence. An optional adaptive policy investigation reads deployed policy snapshots, deployment history, and Cisco guidance to check what can explain the recorded result.

The original rules and bounded LangGraph workflow remain available as baselines. The new policy investigator uses an explicit Python state loop with at most five model calls and four evidence reads. [Adaptive investigation and recovery](#investigate-deployed-policy-with-adaptive-tool-reads) · [Architecture](docs/sentinelai/ARCHITECTURE.md)

[Public synthetic demo](https://santhosh2bhat.github.io/sentinelai/) · [AI investigation replay](https://santhosh2bhat.github.io/sentinelai/investigation.html) · [Source repository](https://github.com/Santhosh2Bhat/sentinelai) · [Release history](https://github.com/Santhosh2Bhat/sentinelai/releases) · [Historical container and CI run](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237472264)

## Run Phase 1 locally

Use Python 3.11 or later. The rules checks and evaluator run locally with the bundled synthetic examples.

```bash
python3 -m pip install -r requirements.txt
python3 -m sentinelai alerts --file examples/sentinelai-alerts.jsonl
python3 -m sentinelai triage --case ftd-would-drop
python3 -m sentinelai triage --case ftd-drop
python3 -m sentinelai triage --case ftd-block
python3 -m sentinelai eval
```

## Check an expected outcome

Supply the expected Snort Inline Result, the expected connection end action, or both. SentinelAI compares those expectations with the evidence for the selected intrusion and reports `PASS`, `MISMATCH`, or `INCONCLUSIVE`.

```bash
python3 -m sentinelai triage --case ftd-block --expect-snort block --expect-connection blocked
python3 -m sentinelai triage --case ftd-would-drop --expect-snort drop
python3 -m sentinelai triage --case ftd-alert-only --expect-connection allowed
```

Add `--json` to include the status and per-field comparisons under `policy_check` in the triage report. Checklist recommendations follow the requested fields: a Snort-only check does not ask the analyst to resolve unrelated connection evidence, and a connection-only check does not introduce an unrequested Snort policy question.

## Run a saved checklist

Edit and review expectations in the [JSON checklist](examples/policy-checklist.json). Use the same checklist with a fresh event export and time window after each rollout. This synthetic example includes a matching pilot, a branch with a mismatch, and a branch with no matching intrusion.

```bash
python3 -m sentinelai checklist --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z
```

The checklist can hold up to 200 cases. Each case has a unique ID, a device and signature ID pair, and at least one expected outcome. The run window includes its start and excludes its end. SentinelAI selects the intrusion in that window and looks across the supplied export for its corresponding connection records. With zero or multiple matching intrusions, it returns `INCONCLUSIVE` and explains why.

Use `--json` for a structured report with source references and a SHA-256 fingerprint of the validated checklist. The command exits with `0` when all cases pass, `1` when any case mismatches or is inconclusive, and `2` for invalid input. The sample above exits with `1`.

## Run the investigation screen and API locally

```bash
python3 -m pip install -r requirements.txt
python3 -m uvicorn sentinelai.api:app --host 127.0.0.1 --port 8000
```

Open the investigation screen and select a case to review its expected outcomes, observed values, and source records. **Run sample** repeats the check through `POST /v1/checklist-runs`, which returns the same structured report as the CLI. [Investigation screen](http://127.0.0.1:8000/) · [Interactive API docs](http://127.0.0.1:8000/docs) · [Sample API request](docs/sentinelai/README.md#call-the-checklist-api)

Under **Run your own check**, choose a normalized FTD export, enter the start and end times in UTC, and select **Run check**. Add a checklist JSON file to use your own expectations, or leave it empty to use the bundled checklist. For a repeatable test, choose `examples/policy-run.jsonl` with the window `2026-12-03 10:00:00` to `2026-12-03 10:05:00` UTC. The results match the CLI sample above.

To import an FTD syslog file, select **FTD syslog (ISO timestamp)** as the file format. The importer accepts single-line `%FTD` intrusion, connection-start, and connection-end messages with an ISO timestamp and timezone at the start of the header. Use `examples/ftd-syslog.log` for a synthetic example with the same UTC window. It shows a connection starting with Allow, an intrusion reporting Block, and a connection end reporting Block. The Branch A checklist case passes. [Cisco security-event syslog fields](https://www.cisco.com/c/en/us/td/docs/security/firepower/Syslogs/fptd_syslog_guide/security-event-syslog-messages.html)

The CLI uses the same importer.

```bash
python3 -m sentinelai triage --file examples/ftd-syslog.log --input-format ftd-syslog --alert r002
```

Under **Create a checklist**, choose a reference export or leave it empty and select **Find rules** to use the sample. Select a device and SID, enter your expected outcomes, and add each case. **Download checklist** saves a JSON file you can use in the CLI or under **Run your own check** with a fresh export.

Select a result and use **Review handoff** to approve, edit, or reject its next check. Enter a reviewer label and choose **Download review**. An edit requires a replacement next check. **Download report** saves the source checklist report whose exact bytes are identified by the review's SHA-256. The local `POST /v1/reviews` endpoint uses the CLI's review validation and returns the decision, findings, and citations. Keep both downloads together. The server processes reviews in memory.

## Benchmark concurrent checklist runs

```bash
python3 -m sentinelai bench-api
python3 -m sentinelai bench-api --requests 120 --concurrency 8 --json
```

The command starts a temporary loopback API and sends 120 HTTP requests with up to 8 in flight by default. Every export contains 500 synthetic FTD events. The requests alternate between an expected pass and mismatch for the same checklist case. Each response must return the expected outcome and source evidence for its own export.

The report gives p50 and p95 request latency, throughput, and failure counts. Latency covers opening the HTTP connection through reading the response body. The benchmark also checks that a 501-event export returns HTTP 422 and that a valid request still works afterward. Warmup and recovery checks run outside the measured sample. The command exits with a failure status if any response check fails.

The December 18 local Mac run verified 120/120 responses with zero failures at eight concurrent requests. It rejected the 501-event import with HTTP 422 and verified the valid request afterward. The earlier single-request baseline used an ARM64 Mac, Python 3.11, and one Uvicorn worker.

| Run | Max requests in flight | p50 | p95 | Requests per second |
| --- | ---: | ---: | ---: | ---: |
| Historical baseline | 1 | 3.8 ms | 4.3 ms | 245.1 |
| December 18 local run | 8 | 29.16 ms | 37.87 ms | 261.43 |

Use the same settings and machine when comparing changes. These runs cover the local checklist endpoint with synthetic exports; they do not measure production traffic.

## Run the local Docker demo

With Docker Engine 28 or later running, build the image from the project directory and start the dashboard on your Mac or PC.

```bash
docker build -t sentinelai-demo .
docker run --rm --init --name sentinelai-demo \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges=true \
  --memory=256m --pids-limit=128 \
  -p 127.0.0.1:8000:8000 sentinelai-demo
```

Open the dashboard and select **Run sample** to see a pass, a mismatch, and an inconclusive case with evidence. The container runs the rules workflow with bundled synthetic evidence. The host port binds to loopback and the health check reads the same sample endpoint the dashboard uses. Press **Ctrl+C** to stop the demo. [Local dashboard](http://127.0.0.1:8000/) · [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

Run the offline evaluations from the same image.

```bash
docker run --rm --network=none sentinelai-demo python -m sentinelai eval
docker run --rm --network=none sentinelai-demo python -m sentinelai eval-investigation
docker run --rm --network=none sentinelai-demo python -m sentinelai eval-investigation --suite audit
```

## Build the static portfolio demo

Build the browser demo into a new directory and serve it locally for review.

```bash
python3 -m sentinelai build-demo --output public-demo
python3 -m http.server 8000 --bind 127.0.0.1 --directory public-demo
```

Open the preview and select a case or an evidence link such as **View r001**. The build uses the same Python rules and evidence as the local API to generate the bundled synthetic report. The browser loads the results directly from the build, which can be deployed to a GitHub Pages project site. [Local preview](http://127.0.0.1:8000/) · [GitHub Pages project sites](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#types-of-github-pages-sites)

The build also includes `/investigation.html`, an investigation replay with step controls, source citations, recorded usage, and a fixed-collector comparison when present in the recording. It makes no live model calls. At the final step, a reviewer can choose an assessment and download feedback locally; the page sends no feedback to a server. The assessment starts blank and records no human review until someone chooses it. [Local replay](http://127.0.0.1:8000/investigation.html)

The [Publish SentinelAI demo workflow](.github/workflows/pages.yml) builds and checks the static artifact, then deploys it to GitHub Pages when manually dispatched from the repository's default branch. Configure the repository's Pages source as **GitHub Actions**. Its deployment job reports the published URL.

## Run the tests

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m unittest discover -s tests
python3 -m sentinelai eval
python3 -m sentinelai eval-policy --suite dev --require-quality
```

The published v0.2.0 local checks and [hosted CI at `60ae8c5`](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50365814828) passed 205 tests and all prior offline gates. Current v0.2.1 local checks passed 217 tests, including recovery from a reopened SQLite journal without repeating inference or usage for the saved selected read. Both development and validation reference evaluations pass 4/4 for each strategy. Reference execution reports `offline_reference`, so those evaluations establish local contracts rather than live-model quality. The separate live validation result is below; new hosted CI is tracked through the workflow link.

## Continuous integration

The [GitHub Actions workflow](.github/workflows/ci.yml) runs on pull requests, pushes to `main`, and manual dispatch. It runs the tests, triage and guidance evaluations, and both investigation suites, builds the Docker image, and checks health, dashboard assets, the normalized sample checklist, and the native syslog example. Every rules finding, evidence check, next check, and guidance case must pass. A separate step changes one next-check return value in a temporary package copy: the evaluator must fail at 7/8 next checks while findings and evidence remain 8/8, then pass at 8/8 after restoration. The workflow uses synthetic evidence and needs no AWS credentials. Policy checks include development and validation reference gates and tests asserting the known invalid-oracle block; they do not claim a strict pass of the defective original held-out suite. The original v0.1 hosted CI passed 105 tests. The linked v0.2 engineering run passed 205 tests, the regression drill, Docker build, and container samples. [Current hosted CI status](https://github.com/Santhosh2Bhat/sentinelai/actions/workflows/ci.yml)

## Project guides

- [Code walkthrough with breakpoints](docs/sentinelai/README.md#code-walkthrough)
- [Architecture and investigation workflow](docs/sentinelai/ARCHITECTURE.md)
- [Build phases and study plan](docs/sentinelai/PLAN.md)
- [Interview question bank](docs/sentinelai/INTERVIEW.md)

## Retrieve Cisco guidance

Search the bundled passages for the FMC release you are investigating. The same keyword retriever supplies source citations to the CLI and the investigation agent.

```bash
python3 -m sentinelai guidance --release 7.7 \
  --query 'Why did the Snort rule say Would Block after a Prevention rollout?'
python3 -m sentinelai eval-guidance
```

The corpus covers selected FMC 7.1 and 7.7 topics. The evaluator measures top-1 hits, full coverage within the top three, the fraction of returned passages that are relevant, and correct abstentions on a separate synthetic query set. It exits nonzero when a case misses. Use `eval-guidance --json` to inspect the expected and returned passages for each query.

### Compare with local embeddings

Install the optional dependencies and cache the pinned MiniLM model once.

```bash
python3 -m pip install -r requirements-embeddings.txt
HF_HUB_DISABLE_IMPLICIT_TOKEN=1 hf download sentence-transformers/all-MiniLM-L6-v2 \
  config.json tokenizer.json tokenizer_config.json special_tokens_map.json vocab.txt model.safetensors \
  --revision c9745ed1d9f207416be6d2e6f8de32d1f16199bf
python3 -m sentinelai eval-guidance --compare
python3 -m sentinelai guidance --hybrid --release 7.1 \
  --query 'Which connection record shows the final action, and how do I link it to the intrusion?'
```

Hybrid search filters by FMC release, adds passages above a cosine similarity cutoff of 0.30, and combines keyword and embedding ranks with reciprocal rank fusion. The cutoff was chosen on separate synthetic probes. Add `--json` to the comparison to see the model revision, cutoff, and per-query results. Queries and embeddings stay on the local machine. [Pinned MiniLM model](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/tree/c9745ed1d9f207416be6d2e6f8de32d1f16199bf)

| Metric on 12 labeled queries | Keyword | Hybrid |
|---|---:|---:|
| Relevant first result | 8/8 | 8/8 |
| All required passages in the top three | 8/8 | 8/8 |
| Relevant passages among those returned | 10/12 | 10/19 |
| Correct abstentions | 4/4 | 4/4 |

The latest comparison uses the cached pinned MiniLM model and the unchanged synthetic query set. Both methods recover all required passages, and keyword retrieval returns fewer irrelevant passages. The investigation agent uses keyword retrieval by default. Earlier keyword misses were addressed by recognizing final connection actions as end-of-connection terminology and using specific passage-heading overlap.

## Investigate deployed policy with adaptive tool reads

The adaptive policy investigator remains experimental after the published v0.2.0 preview. The v0.2.1 protocol and separate validation result are documented below. The fixed collector is the current measured policy baseline: select `--strategy fixed` with a fresh journal to use it. Both remain subject to evidence checks and analyst review; the live results below establish no adaptive advantage. A selected normalized event is loaded before the model starts. The model sees a catalog of artifact IDs, kinds, and revision identifiers; policy values appear only after a read. After each result, it chooses the next policy snapshot, deployment history, release-filtered guidance search, or finish action. The application supplies no precomputed route.

```bash
python3 -m pip install -r requirements-agent.txt
mkdir -m 700 -p .sentinel-runs
python3 -m sentinelai investigate-policy --example c047 \
  --run-state .sentinel-runs/c047-v2.sqlite3 --inference-scope global --json
```

This command uses metered Bedrock inference. The loop allows at most four reads and five model calls including finish. Python checks device and SID scope, snapshot validity at the relevant time, the revision active in deployment history, guidance support, and citations. It requires the most specific supported outcome and preserves uncertainty when evidence is missing or contradictory. A finding that policy is consistent with a hypothetical action does not establish network delivery or a unique root cause. This loop is implemented in Python; the earlier `investigate` command below retains LangGraph.

For your own approved inputs, replace `--example` with all of `--checklist`, `--file`, `--start`, `--end`, `--case-id`, `--release`, and `--context`. The context file supplies typed policy snapshots and deployment histories; its [contract](sentinelai/policy_context.py) is separate from the event export. `--input-format ftd-syslog` selects the supported native importer. Use a new `--run-state` for a fresh investigation.

### Protocol bounds in v0.2.1

When a response proposes two to four read calls, the application validates the entire batch, executes only its first read, and discards the rest. The next model decision receives a fresh projection containing that read’s result. Malformed, duplicate, mixed read/finish, or otherwise invalid batches fail before any read from that batch executes. The four-read/five-call bounds stay the same. `proposed_read_count` is recorded only for a valid proposed batch.

Source descriptions distinguish event IDs (`r...`), policy snapshots (`p...`), deployment histories (`d...`), and guidance passage IDs from observation rows (`o...`). An observation row is not a source citation. These protocol changes do not establish the cause of the earlier invalid-tool failures.

### Resume or reconcile a policy investigation

Protocol fingerprint `adaptive-2` rejects `adaptive-1` journals. Start a new run in a new journal after this upgrade; there is no automatic migration. The commands here use a new `c047-v2.sqlite3` path.

Within the same protocol version, repeat the same investigation command with `--resume`. A completed run returns its saved result without another provider request; an interrupted run continues only when its journal state permits it and its input/model fingerprint matches.

```bash
python3 -m sentinelai policy-run-status --run-state .sentinel-runs/c047-v2.sqlite3
python3 -m sentinelai investigate-policy --example c047 \
  --run-state .sentinel-runs/c047-v2.sqlite3 --inference-scope global --resume --json
```

`policy-run-status` returns operational metadata only. The private SQLite journal uses owner-only permissions, compare-and-swap leases, saved tool actions, and an attempt record written before each provider request. If the process stops while a provider request is in flight, the response and charge may be unknown. Normal resume blocks that state. After reconciling it, an operator can explicitly acknowledge a possible repeated call and charge:

```bash
python3 -m sentinelai recover-policy-run --run-state .sentinel-runs/c047-v2.sqlite3 \
  --acknowledge-possible-repeat --note 'Reviewed the interrupted request; accept a possible repeat.'
```

Recovery records the acknowledgement; a subsequent explicit `investigate-policy ... --resume` continues the run. The journal does not guarantee exactly-once provider execution. Keep it in a private local directory because it contains the scoped investigation state.

### Evaluate adaptive reads against a fixed collector

```bash
python3 -m sentinelai eval-policy --suite dev --json
python3 -m sentinelai eval-policy --suite dev --bedrock --require-quality \
  --model opus-5.5 --inference-scope global \
  --run-directory .sentinel-runs/dev-comparison --json
```

Without `--bedrock`, the evaluator uses the observable-only `ReferencePolicyModel` and reports `execution: offline_reference`. That mode checks contracts and scoring locally; it supplies no LLM-quality evidence. The live comparison gives both strategies the same event, artifact sources, guidance, verifier, and four-read budget. The fixed collector reads the available artifacts and guidance within that budget, then makes one drafting call. The adaptive loop chooses each read from earlier observations and can spend up to five model calls. Report supported outcomes, evidence coverage, abstentions, fallbacks, reads, latency, usage coverage, and tokens for both paths; a fixed collector may perform better.

The new frozen dataset contains four development and six held-out synthetic cases with separate answer keys. It was agent-authored and reviewed by its author before implementation validation; it has no independent human review. The first held-out run followed two development measurements and an implementation freeze. The paired strict development gate had failed in both measurements; that failure is retained rather than treated as a pass. The held-out set is now exposed diagnostic material, not a fresh holdout for later changes. Add `--adaptive-only` to omit the paired collector, or a new `--run-directory` to retain fresh journals. `--require-quality` fails the selected execution when outcome, evidence, or abstention checks fail; an offline reference pass is still an offline result. [Provenance, hashes, and validation status](docs/sentinelai/PLAN.md#release-evidence-and-remaining-validation)

### Measured policy results

The following three v0.2.0 live comparisons used `global.anthropic.claude-opus-5-5`. Every paired `--require-quality` run failed. Full quality requires the expected outcome, required evidence, guidance and abstention checks, and a result that did not fall back. The latest development and first held-out captures use [frozen source A, `0ccb2fb`](https://github.com/Santhosh2Bhat/sentinelai/tree/0ccb2fbd38969e3f6f1b8b72a04139c9512b48d9); the first development measurement precedes that freeze.

| Run | Strategy | Outcome matches | Full quality | Fallbacks | Reads | Model calls | Input / output tokens | Median case latency |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| First development | Fixed | 4/4 | 3/4 | 0 | 13 | 4 | 8,239 / 2,378 | 6,342.8 ms |
| First development | Adaptive | 4/4 | 4/4 | 0 | 12 | 16 | 33,445 / 3,793 | 11,048.0 ms |
| Latest development | Fixed | 4/4 | 4/4 | 0 | 13 | 4 | 8,471 / 2,633 | 7,452.0 ms |
| Latest development | Adaptive | 3/4 | 3/4 | 1 | 10 | 14 | 29,441 / 2,812 | 10,396.5 ms |
| First held-out | Fixed | 4/6 | 4/6 | 1 | 21 | 6 | 12,876 / 2,869 | 4,051.0 ms |
| First held-out | Adaptive | 4/6 | 3/6 | 2 | 13 | 19 | 39,833 / 3,446 | 9,165.4 ms |

All 63 model attempts reported token usage. The first development run failed because the fixed handoff added guidance to an evidence-insufficiency result. The latest run corrected that behavior, but adaptive selection fell back after an invalid tool call. On the first held-out run, adaptive selection had two invalid-tool fallbacks; fixed collection had one rejected handoff with observation IDs supplied as event citations. Both paths also disagreed with the frozen key on a case whose required evidence included an inaccessible, wrong-SID artifact. The revision-mismatch interpretation is ambiguous across that case’s label and the engine contract. The original labels, scores, and failed gate are unchanged. Current `eval-policy --suite holdout` stops at the oracle preflight with `blocked_reason: invalid_evaluation_oracle` and issue `c056 / unreachable_required_evidence / p001`, making zero model calls. CI checks that known block; it does not claim a strict held-out quality pass. [Scoring details and oracle defect](docs/sentinelai/PLAN.md#first-held-out-oracle-disagreement)

The fixed collector matched more complete quality checks in the latest development and first held-out runs, with fewer calls and lower median latency. Adaptive read totals include early failures; lower read counts do not establish more efficient successful investigations. Later general state and claim hardening uses independently handcrafted unit tests. These source-A captures supply no live-quality pass for a later release head.

The v0.2.0 preview replay includes all four latest-development cases, including the adaptive failure, with source-A provenance. It distinguishes a fallback safe stop from a completed abstention supported by evidence. Offline reference evaluation demonstrates only local contracts; only a captured Bedrock execution supplies real-model evidence. Playback itself makes no inference requests. The owner subsequently reported that the finding/safe-stop distinction and citations were clear in a chat self-test. This supplies self-reported clarity only; visual browser verification, an external analyst pilot, and measured analyst benefit remain pending.

### v0.2.1 validation result

```bash
python3 -m sentinelai eval-policy --suite validation --require-quality --json
python3 -m sentinelai eval-policy --suite validation --bedrock --require-quality \
  --model opus-5.5 --inference-scope global \
  --run-directory .sentinel-runs/validation-comparison --json
```

The first Bedrock validation run at [frozen source D, `f89701f`](https://github.com/Santhosh2Bhat/sentinelai/tree/f89701ffdad7688925c00ae187c253e4be1db7fc) passed the paired strict gate. Both strategies passed outcome, required-evidence, guidance, and abstention checks on all four new synthetic cases, with zero fallbacks and no oracle issues.

| Strategy | Outcome matches | Full quality | Fallbacks | Reads | Model calls | Calls with usage | Input / output tokens | Median case latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fixed | 4/4 | 4/4 | 0 | 13 | 4 | 4/4 | 9,506 / 1,277 | 3,605.5 ms |
| Adaptive | 4/4 | 4/4 | 0 | 11 | 15 | 15/15 | 37,002 / 2,779 | 8,751.5 ms |

Adaptive selection saved two local reads, but used 15 model calls versus four, more tokens, and higher median latency. Fixed collection remains the measured baseline; this result establishes no adaptive quality advantage or analyst benefit.

Every live response proposed a single action, so this run contains no `proposed_read_count` fields and does not exercise batch selection. Batch validation and reopened-journal recovery are covered by local tests. The new pass cannot be attributed to batch handling or source-ID instructions: it uses different cases, the exact cause of the earlier invalid calls is unknown, and a separate baseline diagnostic had already completed the earlier development example. A provider flag intended to disable parallel calls was rejected before inference and was not shipped.

The four validation cases were independently agent-authored and blindly agent-reviewed without reading the old cases, engine, reference controller, or model outputs. They were frozen before the first run, and the implementation team kept them sealed until the source freeze. They have no human review or representative production validation. This first execution exposed the set; future reruns are regression or diagnostic evidence. [Freeze time, hashes, and provenance](docs/sentinelai/PLAN.md#v021-validation-provenance-and-results)

The public replay continues to show all four original source-A development cases, including the failure, for the owner self-test. New source-D traces are separate release evidence. The v0.2.0 failed runs and frozen labels remain unchanged. One owner chat self-report is recorded in the [pilot evidence](docs/sentinelai/PLAN.md#analyst-pilot-protocol). Visual browser verification and external analyst feedback remain pending.

## Investigate a case with Claude on AWS Bedrock

This section documents the original v0.1 bounded LangGraph workflow. Its two-call limit, checkpoint format, and measurements are separate from `investigate-policy`.

The optional agent defaults to Claude Opus 5.5 (`--model opus-5.5`) through `ChatBedrockConverse` from `us-east-1`. The default `--inference-scope us` selects `us.anthropic.claude-opus-5-5`, which can route requests within supported US Regions. For an account approved for global inference, `--inference-scope global` selects `global.anthropic.claude-opus-5-5`. Global inference can process model input and output in supported AWS commercial Regions worldwide. [AWS Opus 5.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-5.html) · [Global inference routing](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

Select `--model haiku-4.5` explicitly for a budget comparison. Reproducing a historical result also requires its workflow commit and dependencies; changing the model alone runs the current workflow. It uses `us.anthropic.claude-haiku-4-5-20251001-v1:0` or `global.anthropic.claude-haiku-4-5-20251001-v1:0` according to the same scope flag. [AWS Haiku 4.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-haiku-4-5.html)

Use an approved AWS profile with Claude access and `bedrock:InvokeModel` permissions for the selected inference profile and its foundation model resources. The AWS SDK resolves credentials from its standard chain. Set `AWS_PROFILE` if you need to select a named profile. AWS bills inference usage through that account. The demo account requires explicit global scope: its US Haiku probe was denied and its global Opus 5.5 probe succeeded. A minimal global Fable 5.2 probe was denied by IAM, so Opus 5.5 is the strongest appropriate model verified for this account; no IAM policy was changed. Keep the US default for accounts approved for that profile. [AWS credential configuration](https://docs.aws.amazon.com/boto3/latest/guide/configuration.html) · [US inference IAM requirements](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html) · [Global inference IAM requirements](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

Use the bundled synthetic Branch A case for the cloud demo. The model receives scoped comparisons, evidence IDs, record types, and relevant public guidance. The local report cites source locations. Exact timestamps are available in the source records.

```bash
python3 -m pip install -r requirements-agent.txt
python3 -m sentinelai investigate --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl \
  --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z \
  --case-id branch-a-prevention --release 7.7 --model opus-5.5 --inference-scope global
```

Python determines the policy result first. Passing cases, cases without evidence, and ambiguous requested evidence return the rules handoff with zero model calls. For an actionable case, LangGraph gives Claude one read-only lookup and a second call to select a next check from approved options. A typed local candidate can request missing identity fields, an end record, or review of an unsupported action or Inline Result only when the cited records support that request. Policy or inspection-mode checks require retrieved Cisco guidance for the selected release. Reading a record instead is rejected with `guidance_required` before drafting, including on checkpoint resume. Python validates the choice and citations before showing the recommendation. If a step fails, the CLI returns the rules report and the fallback reason. Add `--json` to inspect the report and per-step timings. The workflow disables LangSmith tracing and reports its steps locally.

Opus uses adaptive thinking at medium effort with a 4,096-token output limit that includes reasoning. Lookup selection uses automatic tool choice, and the handoff uses Bedrock's native JSON schema output followed by the same strict local validation. The read timeout is 120 seconds with no SDK retries. Refusals, rejected completions, and responses that reach the token limit are discarded. Failures return the rules report without automatically switching to a cheaper model.

Use `--trace-only` in place of `--json` to export a diagnostic JSON record with a trace ID, the model, the outcome code, step timing, and token usage. That record contains operational fields only. A step keeps its reported input and output counts even if the tool call or handoff fails validation. The trace counts attempts separately from replies with reported usage, so a rejected credential or timeout can leave usage unknown. AWS tracks billing separately. [Bedrock token usage fields](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_TokenUsage.html)

### Pause an investigation and resume it

Use a new checkpoint path to pause after a successful lookup.

```bash
mkdir -m 700 -p .sentinel-checkpoints
python3 -m sentinelai investigate --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl \
  --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z \
  --case-id branch-a-prevention --release 7.7 --model opus-5.5 --inference-scope global \
  --pause-after-lookup .sentinel-checkpoints/branch-a.sqlite3
```

Repeat the command with `--resume-from .sentinel-checkpoints/branch-a.sqlite3` in place of `--pause-after-lookup`, keeping the same model and inference scope. The local SQLite checkpoint contains the lookup reference, trace, and a fingerprint of the normalized inputs. Resume checks that fingerprint, rebuilds the scoped lookup result from the same inputs, and enters LangGraph at the handoff step. The trace keeps its original ID and includes both stages. Workflow version 2 is part of the fingerprint: checkpoints created by the earlier handoff workflow are rejected and must be created again.

SQLite claims a checkpoint before drafting so only one resume can use that file. If the process stops after that claim, the handoff outcome may be unknown and another resume is rejected. The checkpoint covers the successful lookup boundary. Keep checkpoint files in a private local directory.

## Compare rules, fixed lookup and model-selected lookup

These commands and the eight-case results below belong to the original v0.1 workflow. Use `eval-policy` for the new four-case development and six-case held-out policy investigation.

```bash
python3 -m sentinelai eval-investigation --suite regression
python3 -m sentinelai eval-investigation --suite audit
python3 -m sentinelai eval-investigation --suite regression --bedrock --compare-fixed \
  --require-quality --model opus-5.5 --inference-scope global --json
python3 -m sentinelai eval-investigation --suite audit --bedrock --compare-fixed \
  --require-quality --model opus-5.5 --inference-scope global --json
```

`regression` is the default suite. Each suite has eight versioned synthetic cases and a separate answer key. The audit cases were separately agent-authored and their hashes frozen before the first run. They exposed a Snort-only recommendation bug: rules scored 7/8 next checks before the scope fix and 8/8 afterward, with findings and evidence at 8/8 throughout. The audit set is now regression coverage; it has no external human review and establishes no production generalization. [Dataset provenance and hashes](docs/sentinelai/PLAN.md#release-evidence-and-remaining-validation)

Both Claude paths start from the same verified facts, have the same lookup limit, and use the same model, handoff prompt, and citation checks. They can retrieve different evidence. The fixed path builds its lookup from case facts and makes one Claude call when the lookup succeeds. The model-selected path makes one call to choose the lookup and one to draft the handoff when both steps succeed. Ambiguous intrusion selection or conflicting requested end actions defer to the analyst without model calls. Free-text signature and reason fields, including synthetic prompt-injection canaries in the audit set, are excluded from model inputs and tool results.

The report shows next-check accuracy, citation support, abstentions, fallbacks, latency, model calls, and token usage. Its paired score includes the rules recommendation when a path falls back; assisted-only scores show how often assistance itself succeeds. Every invocation gates rules findings, evidence, and next checks, plus preservation of findings and supported assisted citations. `--require-quality` additionally requires correct, supported assistance on every non-abstention case and correct deferral on every labeled abstention; it requires `--bedrock`. An actionable rules fallback cannot pass that stricter gate.

Use only the bundled synthetic cases for global inference. `--inference-scope global` requires `--bedrock`; Bedrock calls are metered under the configured AWS profile. A credential or access failure stops further calls while rules still cover the full set. The answer key stays local. Token usage is measured; AWS billing is separate.

<a id="current-workflow-comparison"></a>

### Historical v0.1 workflow comparison

The final December 18 v0.1 run of each suite used `global.anthropic.claude-opus-5-5`, the pinned dependencies, and that workflow’s guidance-routing guard. Both strict commands exited 0. Rules and both Claude paths scored 8/8 findings, evidence, and next checks in each suite, with zero unsupported assisted citations.

| Suite | Claude path | Correct assisted checks | Correct deferrals | Model calls with usage | Input / output tokens | Median case latency |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Regression | Fixed lookup | 4/4 | 4/4 | 4/4 | 3,877 / 192 | 796.2 ms |
| Regression | Model-selected lookup | 4/4 | 4/4 | 8/8 | 8,621 / 1,031 | 1,658.8 ms |
| Audit | Fixed lookup | 6/6 | 2/2 | 6/6 | 5,185 / 265 | 1,607.2 ms |
| Audit | Model-selected lookup | 6/6 | 2/2 | 12/12 | 11,121 / 720 | 3,375.7 ms |

All 30 model calls reported usage. The regression paths each returned four intentional rules deferrals, and the audit paths each returned two; those cases made no model calls. Latencies include those deferrals. Model-selected lookup matched fixed lookup and rules on these known synthetic cases, used twice the model calls, and roughly doubled median case latency. This run establishes no recommendation-quality advantage for the extra lookup decision and no measured analyst benefit.

The first December 18 v0.1 candidate with supported local checks failed the strict gate on both suites: fixed lookup scored 8/8 next checks, while model-selected lookup scored 6/8. The selected path used generic record review for two policy cases per suite rather than retrieving the required guidance. Findings and evidence stayed 8/8 and unsupported assisted citations stayed at zero. Those failed attempts are part of the development record; safety preservation alone did not satisfy the quality gate.

### Historical Opus 5.5 comparison at `da8c9d7`

The [workflow and dependencies at `da8c9d7`](https://github.com/Santhosh2Bhat/sentinelai/blob/da8c9d7/README.md#current-opus-55-comparison) produced these measurements on eight synthetic cases before the handoff and request-scope fixes. They are retained as the before measurement.

| Metric | Rules | Fixed lookup + Opus | Opus-selected lookup |
| --- | ---: | ---: | ---: |
| Correct findings and case evidence | 8/8 | 8/8 | 8/8 |
| Correct next checks including fallbacks | 8/8 | 4/8 | 4/8 |
| Correct assisted next checks | — | 2/6 | 2/6 |
| Rules fallbacks | — | 2 | 2 |
| Model calls with reported usage | 0 | 6/6 | 12/12 |
| Input tokens | 0 | 5,157 | 11,008 |
| Output tokens | 0 | 269 | 1,366 |
| Median case latency, including fallbacks | 0.1 ms | 1,734.6 ms | 4,045.5 ms |
| Unsupported assisted citations | — | 0 | 0 |

Both Opus paths assisted all six eligible cases. The passing case and the case with no evidence used rules without model calls. Four assisted handoffs selected generic record review instead of the labeled specific next check; that workflow restricted those incomplete or conflicting cases to the generic option. Opus completed the eligible lookups and preserved the findings, but the model upgrade alone did not repair the workflow. Those observations motivated the local evidence checks and explicit abstention policy. Analyst usefulness still requires human review.

### Historical Haiku 4.5 comparison at `293c7df`

The [workflow and dependencies at `293c7df`](https://github.com/Santhosh2Bhat/sentinelai/blob/293c7df/README.md#compare-rules-fixed-lookup-and-model-selected-lookup) produced the earlier global Haiku 4.5 results on the same eight synthetic cases. `--model haiku-4.5` on current code does not reproduce that earlier workflow.

| Metric | Rules | Fixed lookup + Haiku | Haiku-selected lookup |
| --- | ---: | ---: | ---: |
| Correct findings and case evidence | 8/8 | 8/8 | 8/8 |
| Correct next checks including fallbacks | 8/8 | 4/8 | 6/8 |
| Correct assisted next checks | — | 2/6 | 0/2 |
| Rules fallbacks | — | 2 | 6 |
| Model calls with reported usage | 0 | 6/6 | 8/8 |
| Input tokens | 0 | 6,636 | 8,024 |
| Output tokens | 0 | 506 | 618 |
| Unsupported assisted citations | — | 0 | 0 |

Both historical Haiku workflows preserved the Python findings. Four model-selected lookups fell back after invalid tool calls. The two successful agent handoffs chose a generic review that missed the labeled next check. The 6/8 score includes six rules fallbacks and does not establish better assisted recommendations than Opus. These historical measurements also favored rules.

## Three-minute walkthrough

The 180-second annotated CLI composition uses actual captured offline command outputs, synthetic evidence, paced text reveals, and English captions. It has no audio narration. Its scripted review demonstrates the review format; it is not analyst feedback or a browser recording. [MP4 walkthrough](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-3min.mp4) · [Capture evidence archive](https://github.com/Santhosh2Bhat/sentinelai/releases/download/v0.1.0/sentinelai-cli-walkthrough-evidence.zip) · [`v0.1.0` release](https://github.com/Santhosh2Bhat/sentinelai/releases/tag/v0.1.0) · [Walkthrough script and interview notes](docs/sentinelai/INTERVIEW.md#three-minute-walkthrough)

## Review a handoff

Save a checklist report and inspect the cited records before recording a decision. The synthetic rollout includes a mismatch, so the checklist command exits with status 1 after writing the report.

```bash
mkdir -m 700 -p .sentinel-reviews
(
  umask 077
  set -C
  python3 -m sentinelai checklist --checklist examples/policy-checklist.json \
    --file examples/policy-run.jsonl \
    --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z --json \
    > .sentinel-reviews/rollout-report.json
)
```

For Branch A, an analyst can replace the suggested next check with a more specific one.

```bash
python3 -m sentinelai review --report .sentinel-reviews/rollout-report.json \
  --case-id branch-a-prevention --reviewer analyst-demo --decision edit \
  --next-check 'Verify the deployed Snort inspection mode at the time of the intrusion.' \
  --note 'The cited intrusion shows Would block and the connection end shows Allow.' \
  --output .sentinel-reviews/branch-a-review.json
```

Choose `approve` to keep the original recommendation or `reject` to leave the reviewed recommendation empty. Use `--next-check` with `edit`. The review record preserves the original findings, recommendation, and citations, records the reviewer label, and includes the SHA-256 of the saved report. The same command accepts a completed `investigate --json` report and records its trace ID when available. Use a new output file for each decision.

## Read case evidence from an MCP client

A local MCP client launches SentinelAI over standard input and output. The launch arguments select the checklist, event export, test window, and one case for the lifetime of the process. The server exposes one read-only tool, `read_evidence`, using the same scoped evidence lookup as LangGraph.

```bash
python3 -m pip install -r requirements-mcp.txt
python3 -m sentinelai mcp --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl \
  --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z \
  --case-id branch-a-prevention
```

Run that command through a client. For a runnable example, `python3 -m unittest discover -s tests -p test_mcp.py -v` launches the server in a separate process and calls it over MCP. In Branch A, `{"record_id":"r001"}` returns the typed intrusion comparison with expected `block` and observed `would_block`. `r003` exists in the same export under the pilot case and returns the same rejection as an unknown record. Tool responses contain the normalized event type and verified comparisons, and stderr logs contain only the lookup outcome. [MCP client transports](https://py.sdk.modelcontextprotocol.io/client/transports/)
