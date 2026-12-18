# SentinelAI

SentinelAI checks Cisco Secure Firewall Threat Defense (FTD) events against expected behavior. It verifies one intrusion or a saved checklist and reports the Snort 3 result, the matching connection action, and the evidence behind each verdict.

[Public synthetic demo](https://santhosh2bhat.github.io/sentinelai/) · [Source repository](https://github.com/Santhosh2Bhat/sentinelai) · [Verified container and CI run](https://github.com/Santhosh2Bhat/sentinelai/actions/runs/50237472264)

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

Add `--json` to include the status and per-field comparisons under `policy_check` in the triage report.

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

An example baseline on one ARM64 Mac with Python 3.11 and a single Uvicorn worker verified all 120 responses at each setting.

| Max requests in flight | p50 | p95 | Requests per second |
| ---: | ---: | ---: | ---: |
| 1 | 3.8 ms | 4.3 ms | 245.1 |
| 8 | 29.0 ms | 36.5 ms | 263.0 |

Use the same settings and machine when comparing changes. This baseline covers the checklist endpoint with synthetic exports.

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
```

## Build the static portfolio demo

Build the browser demo into a new directory and serve it locally for review.

```bash
python3 -m sentinelai build-demo --output public-demo
python3 -m http.server 8000 --bind 127.0.0.1 --directory public-demo
```

Open the preview and select a case or an evidence link such as **View r001**. The build uses the same Python rules and evidence as the local API to generate the bundled synthetic report. The browser loads the results directly from the build, which can be deployed to a GitHub Pages project site. [Local preview](http://127.0.0.1:8000/) · [GitHub Pages project sites](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages#types-of-github-pages-sites)

The [Publish SentinelAI demo workflow](.github/workflows/pages.yml) builds and checks those five static files, then deploys them to GitHub Pages when manually dispatched from the repository's default branch. Configure the repository's Pages source as **GitHub Actions**. Its deployment job reports the published URL.

## Run the tests

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m unittest discover -s tests
python3 -m sentinelai eval
```

## Continuous integration

The [GitHub Actions workflow](.github/workflows/ci.yml) runs on pull requests, pushes to `main`, and manual dispatch. It runs the tests and all three offline evaluations, builds the Docker image, and checks health, dashboard assets, the normalized sample checklist, and the native syslog example. Every guidance case must pass. The workflow uses synthetic evidence and needs no AWS credentials.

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

## Investigate a case with Claude on AWS Bedrock

The optional agent defaults to Claude Opus 5.5 (`--model opus-5.5`) through `ChatBedrockConverse` from `us-east-1`. The default `--inference-scope us` selects `us.anthropic.claude-opus-5-5`, which can route requests within supported US Regions. For an account approved for global inference, `--inference-scope global` selects `global.anthropic.claude-opus-5-5`. Global inference can process model input and output in supported AWS commercial Regions worldwide. [AWS Opus 5.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-5.html) · [Global inference routing](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

Select `--model haiku-4.5` explicitly for a budget run or to repeat the historical comparison below. It uses `us.anthropic.claude-haiku-4-5-20251001-v1:0` or `global.anthropic.claude-haiku-4-5-20251001-v1:0` according to the same scope flag. [AWS Haiku 4.5 model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-haiku-4-5.html)

Use an approved AWS profile with Claude access and `bedrock:InvokeModel` permissions for the selected inference profile and its foundation model resources. The AWS SDK resolves credentials from its standard chain. Set `AWS_PROFILE` if you need to select a named profile. AWS bills inference usage through that account. The demo account requires explicit global scope: its US Haiku probe was denied and its global Opus 5.5 probe succeeded. A minimal global Fable 5.2 probe was denied by IAM, so Opus 5.5 is the strongest appropriate model verified for this account; no IAM policy was changed. Keep the US default for accounts approved for that profile. [AWS credential configuration](https://docs.aws.amazon.com/boto3/latest/guide/configuration.html) · [US inference IAM requirements](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html) · [Global inference IAM requirements](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html)

Use the bundled synthetic Branch A case for the cloud demo. The model receives scoped comparisons, evidence IDs, record types, and relevant public guidance. The local report cites source locations. Exact timestamps are available in the source records.

```bash
python3 -m pip install -r requirements-agent.txt
python3 -m sentinelai investigate --checklist examples/policy-checklist.json \
  --file examples/policy-run.jsonl \
  --start 2026-12-03T10:00:00Z --end 2026-12-03T10:05:00Z \
  --case-id branch-a-prevention --release 7.7 --model opus-5.5 --inference-scope global
```

Python determines the policy result first. LangGraph gives Claude one read-only lookup and a second call to select a next check from approved options. Python validates the selection and cited IDs before showing the recommendation. If a step fails, the CLI returns the rules report and the fallback reason. Add `--json` to inspect the report and per-step timings. The workflow disables LangSmith tracing and reports its steps locally.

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

Repeat the command with `--resume-from .sentinel-checkpoints/branch-a.sqlite3` in place of `--pause-after-lookup`, keeping the same model and inference scope. The local SQLite checkpoint contains the lookup reference, trace, and a fingerprint of the normalized inputs. Resume checks that fingerprint, rebuilds the scoped lookup result from the same inputs, and enters LangGraph at the handoff step. The trace keeps its original ID and includes both stages.

SQLite claims a checkpoint before drafting so only one resume can use that file. If the process stops after that claim, the handoff outcome may be unknown and another resume is rejected. The checkpoint covers the successful lookup boundary. Keep checkpoint files in a private local directory.

## Compare rules, fixed lookup and model-selected lookup

```bash
python3 -m sentinelai eval-investigation
python3 -m sentinelai eval-investigation --bedrock --model opus-5.5 --inference-scope global --json
python3 -m sentinelai eval-investigation --bedrock --compare-fixed --model opus-5.5 --inference-scope global --json
```

The first command scores Python's findings, evidence IDs, and next checks on eight versioned synthetic cases. The second runs the model-selected lookup and handoff on the same cases. The third adds a fixed lookup so you can measure what the model's lookup decision contributes beyond drafting the handoff. Use only the bundled synthetic cases for this global inference evaluation. `--inference-scope global` requires `--bedrock` on the evaluator.

Both Claude paths start from the same verified facts, have the same lookup limit, and use the same model, handoff prompt, and citation checks. They can retrieve different evidence. The fixed path builds its lookup from case facts and makes one Claude call when the lookup succeeds. The model-selected path makes one call to choose the lookup and one to draft the handoff when both steps succeed.

The report shows next-check accuracy, citation relevance, abstentions, fallbacks, latency, and model calls and tokens for each strategy. The paired score counts cases evaluated by both Claude paths and includes the rules recommendation whenever a path falls back. The answer key stays local. Both Bedrock commands use metered inference under the configured AWS profile. A credential or access failure stops further Bedrock calls while rules still cover the full set.

### Current Opus 5.5 comparison

One live run with the pinned dependencies and `global.anthropic.claude-opus-5-5` completed all eight frozen synthetic cases without an access failure.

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

Both Opus paths assisted all six eligible cases. The passing case and the case with no evidence used rules without model calls. Four assisted handoffs selected generic record review instead of the labeled specific next check; the current handoff flow restricts those incomplete or conflicting cases to that generic option. Opus completed the eligible lookups and preserved the findings, but changing the model did not fix this workflow limitation. Rules remain strongest on this set at 8/8 next checks, and analyst usefulness still requires human review.

### Historical Haiku 4.5 comparison

The earlier live run used the same eight synthetic cases with the global Haiku 4.5 profile. To repeat that configuration, select Haiku explicitly:

```bash
python3 -m sentinelai eval-investigation --bedrock --compare-fixed \
  --model haiku-4.5 --inference-scope global --json
```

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
