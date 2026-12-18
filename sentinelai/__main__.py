import argparse
import json
from collections import Counter
from datetime import UTC
from pathlib import Path

from pydantic import ValidationError

from sentinelai.cases import evaluate, load_cases
from sentinelai.checklist import ChecklistRun, RunWindow, load_checklist, run_checklist
from sentinelai.guidance import evaluate_guidance, load_corpus, search_guidance
from sentinelai.policy import EXPECTED_CONNECTION, EXPECTED_SNORT, PolicyCheck, PolicyStatus, check_policy
from sentinelai.records import Evidence, InputError, load_log
from sentinelai.triage import ConnectionResult, SnortResult, TriageReport, investigate


def display_status(value: str) -> str:
    return value.replace("_", " ").upper()


def print_alerts(records: tuple[Evidence, ...], sid: int | None) -> None:
    alerts = tuple(
        item for item in records
        if item.record.event_type == "intrusion" and (sid is None or sid == item.record.sid)
    )
    if not alerts:
        print("No matching intrusion events in this export.")
        return
    print("ID\tSOURCE\tTIME (UTC)\tSID\tSIGNATURE\tINLINE RESULT")
    for item in alerts:
        event = item.record
        timestamp = event.timestamp.astimezone(UTC).isoformat()
        print(f"{item.id}\t{item.location}\t{timestamp}\t{event.sid if event.sid is not None else '-'}"
              f"\t{json.dumps(event.signature)}\t{json.dumps(event.inline_result)}")


def print_report(report: TriageReport) -> None:
    alert = report.intrusion
    inline_result = json.dumps(alert.event.inline_result) if alert.event.inline_result else "missing"
    print(f"Snort result: {display_status(report.snort_result)}")
    print(report.snort_explanation)
    print(f"Evidence [{alert.id}, {alert.location}] Inline Result = {inline_result}")
    print(f"Time (UTC): {alert.event.timestamp.astimezone(UTC).isoformat()}")
    print(f"FTD connection: {display_status(report.connection.outcome)}")
    print(report.connection.explanation)
    citations = set(report.connection.evidence_ids)
    for item in report.related:
        event = item.event
        label = "Evidence" if item.id in citations else "Related"
        detail = event.inline_result if event.event_type == "intrusion" else event.action
        reason = f", reason = {json.dumps(event.reason)}" if event.reason else ""
        print(f"{label} [{item.id}, {item.location}] {event.event_type}, logged result = {json.dumps(detail)}{reason}")
    if report.duplicate_records:
        print(f"Duplicate normalized records omitted: {report.duplicate_records}")
    print(f"Next check: {report.next_check}")


def print_policy_check(check: PolicyCheck, heading: str = "Policy check") -> None:
    print(f"{heading}: {display_status(check.status)}")
    labels = {"snort_result": "Snort result", "connection_result": "FTD connection"}
    for comparison in check.comparisons:
        records = ", ".join(comparison.evidence_ids)
        reference = f" [{records}]" if records else ""
        print(f"  {labels[comparison.field]}: expected {display_status(comparison.expected)}, "
              f"observed {display_status(comparison.observed)} ({display_status(comparison.status)}){reference}")


def print_checklist_run(run: ChecklistRun) -> None:
    print(f"Checklist {run.checklist_id}")
    window = run.window
    print(f"Intrusions from {window.start.isoformat()} to {window.end.isoformat()} (end excluded)")
    for case in run.cases:
        if case.policy_check is not None:
            print_policy_check(case.policy_check, heading=case.case_id)
        else:
            print(f"{case.case_id}: {display_status(case.status)} ({case.reason.replace('_', ' ')})")
        for record in case.evidence:
            print(f"  Reviewed [{record.id}, {record.location}]")
        if case.status != PolicyStatus.PASS:
            print(f"  Next check: {case.next_check}")
    counts = Counter(case.status for case in run.cases)
    print(f"{counts[PolicyStatus.PASS]} passed, {counts[PolicyStatus.MISMATCH]} mismatched, "
          f"{counts[PolicyStatus.INCONCLUSIVE]} inconclusive")


def print_investigation_evaluation(result: dict) -> None:
    strategies = (("fixed", "Claude fixed lookup"), ("agent", "Claude-selected lookup"))
    for row in result["cases"]:
        rules = row["rules"]
        rules_check = f'{rules["next_check_id"]} ({"hit" if rules["check_correct"] else "miss"})'
        line = f'{row["case_id"]}\tRules {rules["status"]} · {rules_check}'
        for strategy, label in strategies:
            score = row[strategy]
            if score is not None:
                check = f'{score["next_check_id"]} ({"hit" if score["check_correct"] else "miss"})'
                line += f'\t{label} · {display_status(score["mode"])} · {check} · {score["reason"]}'
        print(line)

    rules = result["rules"]
    total = rules["total"]
    print(f'Rules · findings {rules["findings_correct"]}/{total} · evidence {rules["evidence_correct"]}/{total} '
          f'· next checks {rules["checks_correct"]}/{total} · median {rules["median_latency_ms"]:.3f} ms')
    if result["agent"] is None:
        print("Rules-only run. Use --bedrock to add Claude on the bundled synthetic cases.")
        return
    for strategy, label in strategies:
        score = result[strategy]
        if score is None:
            continue
        latency = score["median_latency_ms"]
        median_latency = "unavailable" if latency is None else f"{latency:.3f} ms"
        print(f'{label} · {score["evaluated"]}/{total} evaluated · {score["assisted"]} assisted '
              f'· {score["fallback"]} fallback · {score["model_calls"]} model calls attempted · median {median_latency}')
        print(f'{label} · usage reported for {score["calls_with_usage"]}/{score["model_calls"]} model attempts '
              f'· {score["input_tokens"]} reported input tokens · {score["output_tokens"]} reported output tokens')
        print(f'{label} · next checks {score["checks_correct"]}/{score["evaluated"]} including fallbacks '
              f'· assisted checks {score["assisted_checks_correct"]}/{score["assisted"]} '
              f'· unsupported citations {score["unsupported_citations"]} '
              f'· correct abstentions {score["correct_abstentions"]}/{score["abstention_cases"]}')
    comparison = result["comparison"]
    if comparison is not None:
        paired = comparison["paired_cases"]
        print(f'Paired next checks including fallbacks · fixed lookup {comparison["fixed_checks_correct"]}/{paired} '
              f'· model-selected lookup {comparison["agent_checks_correct"]}/{paired} '
              f'· fixed only correct {comparison["fixed_only_correct"]} '
              f'· model-selected only correct {comparison["agent_only_correct"]}')
    if result["blocked_reason"] is not None:
        print(f'Bedrock comparison stopped · {display_status(result["blocked_reason"])}')


def print_guidance_metrics(result: dict) -> None:
    print(f"Top-1 hits {result['top1_hits']}/{result['answerable']}")
    print(f"All required passages in top {result['top_k']} · {result['full_hits']}/{result['answerable']}")
    print(f"Relevant returned passages {result['relevant_retrieved']}/{result['total_retrieved']}")
    print(f"Correct abstentions {result['abstained']}/{result['unanswerable']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Triage Cisco FTD intrusion and connection events offline.")
    commands = parser.add_subparsers(dest="command", required=True)
    from sentinelai.adaptive_cli import configure_commands
    configure_commands(commands)
    commands.add_parser("list", help="List the bundled cases and their provenance")
    alerts = commands.add_parser("alerts", help="Find intrusion records in an export before triage")
    alerts.add_argument("--file", required=True, type=Path, help="FTD event export")
    alerts.add_argument("--sid", type=int, help="Filter by Snort signature ID")
    triage = commands.add_parser("triage", help="Explain one intrusion event and its associated connection")
    source = triage.add_mutually_exclusive_group(required=True)
    source.add_argument("--case", help="Bundled case ID (see list)")
    source.add_argument("--file", type=Path, help="FTD event export")
    triage.add_argument("--alert", help="Select an intrusion record such as r001 (required for multi-record files)")
    triage.add_argument("--expect-snort", type=SnortResult, choices=EXPECTED_SNORT,
                        help="Expected Inline Result for the selected intrusion")
    triage.add_argument("--expect-connection", type=ConnectionResult, choices=EXPECTED_CONNECTION,
                        help="Expected action in the matching connection end event")
    triage.add_argument("--json", action="store_true", help="Print the structured report")
    checklist = commands.add_parser("checklist", help="Verify a saved checklist against an event export")
    investigation = commands.add_parser(
        "investigate", help="Send selected case comparisons to Claude on AWS Bedrock for a suggested next check",
    )
    mcp = commands.add_parser("mcp", help="Serve one case's cited evidence to a local MCP client over stdio")
    for command in (checklist, investigation, mcp):
        command.add_argument("--checklist", required=True, type=Path, help="Versioned JSON checklist")
        command.add_argument("--file", required=True, type=Path, help="FTD event export")
        command.add_argument("--start", required=True, help="Start of the test window (ISO 8601 with timezone)")
        command.add_argument("--end", required=True, help="Exclusive end of the test window (ISO 8601 with timezone)")
    for command in (alerts, triage, checklist, investigation, mcp):
        command.add_argument(
            "--input-format", choices=("normalized", "ftd-syslog"), default="normalized",
            help="Event file format. Defaults to normalized JSON or JSON Lines. Syslog requires ISO 8601 timestamps "
                 "with time zones and FTD message IDs 430001, 430002, or 430003.",
        )
    checklist.add_argument("--json", action="store_true", help="Print the structured report")
    investigation_output = investigation.add_mutually_exclusive_group()
    investigation_output.add_argument("--json", action="store_true", help="Print the structured report")
    investigation_output.add_argument(
        "--trace-only", action="store_true", help="Print timings, model usage, and outcome codes without case details",
    )
    checkpoint_action = investigation.add_mutually_exclusive_group()
    checkpoint_action.add_argument(
        "--pause-after-lookup", type=Path, help="Save a new local checkpoint before drafting the handoff",
    )
    checkpoint_action.add_argument(
        "--resume-from", type=Path, help="Draft the handoff from a saved checkpoint using the same inputs",
    )
    for command in (investigation, mcp):
        command.add_argument("--case-id", required=True, help="Case ID from the checklist")
    investigation.add_argument("--release", required=True, help="FMC major.minor release for guidance, such as 7.7")
    evaluation = commands.add_parser("eval", help="Run the rules baseline against the answer key")
    evaluation.add_argument("--json", action="store_true", help="Print per-case expected and actual output as JSON")
    guidance = commands.add_parser("guidance", help="Retrieve cited Cisco guidance for an FMC release")
    guidance.add_argument("--release", required=True, help="FMC major.minor release, such as 7.7")
    guidance.add_argument("--query", required=True, help="Question to search in the bundled guidance")
    guidance.add_argument("--hybrid", action="store_true", help="Add offline MiniLM embeddings to keyword retrieval")
    guidance.add_argument("--json", action="store_true", help="Print the guidance result as JSON")
    guidance_eval = commands.add_parser("eval-guidance", help="Evaluate guidance retrieval against labeled queries")
    guidance_eval.add_argument("--compare", action="store_true", help="Score the keyword and hybrid retrievers on the same queries")
    guidance_eval.add_argument("--json", action="store_true", help="Print retrieval metrics and per-query results as JSON")
    investigation_eval = commands.add_parser("eval-investigation", help="Score next checks on bundled synthetic investigations")
    investigation_eval.add_argument("--bedrock", action="store_true", help="Include metered Claude calls on the bundled cases")
    investigation_eval.add_argument(
        "--suite", choices=("regression", "audit"), default="regression",
        help="Frozen synthetic case set. Audit cases were authored separately and are not human-reviewed.",
    )
    investigation_eval.add_argument(
        "--require-quality", action="store_true",
        help="Require correct assisted next checks on actionable cases and correct abstention (requires --bedrock)",
    )
    investigation_eval.add_argument(
        "--compare-fixed", action="store_true",
        help="Compare Claude-selected lookup with a fixed lookup and the same Claude handoff (requires --bedrock)",
    )
    investigation_eval.add_argument("--json", action="store_true", help="Print the evaluation metrics, case labels, and step traces")
    for command in (investigation, investigation_eval):
        command.add_argument(
            "--model", choices=("opus-5.5", "haiku-4.5"), default="opus-5.5",
            help="Claude model for Bedrock. Defaults to Opus 5.5; Haiku 4.5 is the budget option.",
        )
        command.add_argument(
            "--inference-scope", choices=("us", "global"), default="us",
            help="Bedrock profile routing scope. Global can process requests in supported AWS Regions worldwide.",
        )
    benchmark = commands.add_parser("bench-api", help="Measure concurrent synthetic checklist runs over local HTTP")
    benchmark.add_argument("--requests", type=int, default=120, help="Number of timed requests (default: 120)")
    benchmark.add_argument("--concurrency", type=int, default=8, help="Maximum requests in flight (default: 8)")
    benchmark.add_argument("--json", action="store_true", help="Print the benchmark result as JSON")
    demo = commands.add_parser("build-demo", help="Export the synthetic dashboard as a static site")
    demo.add_argument("--output", required=True, type=Path, help="New directory for the static dashboard files")
    review = commands.add_parser("review", help="Record a human decision on a saved handoff")
    review.add_argument("--report", required=True, type=Path, help="Saved checklist or investigation JSON report")
    review.add_argument("--case-id", required=True, help="Case ID in the saved report")
    review.add_argument("--reviewer", required=True, help="Reviewer label to record")
    review.add_argument("--decision", required=True, choices=("approve", "edit", "reject"), help="Review decision")
    review.add_argument("--next-check", help="Replacement next check for an edit decision")
    review.add_argument("--note", help="Optional explanation for the decision")
    review.add_argument("--output", required=True, type=Path, help="New file for the review JSON")
    args = parser.parse_args()
    if args.command == "triage" and args.case is not None and args.input_format != "normalized":
        triage.error("--input-format ftd-syslog requires --file")
    if args.command == "eval-investigation" and args.compare_fixed and not args.bedrock:
        investigation_eval.error("--compare-fixed requires --bedrock")
    if args.command == "eval-investigation" and args.require_quality and not args.bedrock:
        investigation_eval.error("--require-quality requires --bedrock")
    if args.command == "eval-investigation" and args.inference_scope != "us" and not args.bedrock:
        investigation_eval.error("--inference-scope global requires --bedrock")
    if args.command == "eval-investigation" and args.model != "opus-5.5" and not args.bedrock:
        investigation_eval.error("--model haiku-4.5 requires --bedrock")

    if args.command == "list":
        for case in load_cases().values():
            print(f"{case.id}\t{case.provenance}\t{case.description}")
        return 0
    if args.command == "eval":
        result = evaluate()
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            for row in result["cases"]:
                status = "PASS" if row["passed"] else f"FAIL ({', '.join(row['mismatches'])})"
                print(f"{status}\t{row['case_id']}\t{row['actual']['snort_result']} / {row['actual']['connection_result']}")
            print(f"{result['passed']}/{result['total']} cases passed")
        return 0 if result["passed"] == result["total"] else 1
    try:
        from sentinelai.adaptive_cli import COMMANDS, execute
        if args.command in COMMANDS:
            return execute(args)
        if args.command == "bench-api":
            from sentinelai.benchmark import run_api_benchmark

            result = run_api_benchmark(requests=args.requests, concurrency=args.concurrency)
            recovery = result["recovery"]
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Local checklist API · {result['requests']} requests · up to {result['concurrency']} concurrent "
                      f"· {result['records_per_request']} events per request")
                print(f"Verified {result['successful']}/{result['requests']} responses "
                      f"· {result['requests_per_second']:.1f} requests/s")
                print(f"Latency · p50 {result['p50_ms']:.1f} ms · p95 {result['p95_ms']:.1f} ms "
                      f"· max {result['max_ms']:.1f} ms")
                for failure, count in result["failure_counts"].items():
                    print(f"{failure.replace('_', ' ')} · {count}")
                rejection = recovery["oversized_status"] or "no response"
                follow_up = "verified" if recovery["valid_run_passed"] else "failed"
                print(f"Recovery · 501-event export returned {rejection} · valid follow-up {follow_up}")
            return 0 if result["failed"] == 0 and recovery["passed"] else 1
        if args.command == "review":
            from sentinelai.review import record_review

            record_review(
                args.report, args.output, case_id=args.case_id, reviewer=args.reviewer,
                decision=args.decision, note=args.note, next_check=args.next_check,
            )
            print(f"Saved handoff review to {args.output}")
            return 0
        if args.command == "build-demo":
            from sentinelai.demo import build_demo

            build_demo(args.output)
            print(f"Built the synthetic sample demo in {args.output}")
            return 0
        if args.command == "eval-investigation":
            from sentinelai.investigation_eval import evaluate_investigations, passes_quality_gate

            model = None
            if args.bedrock:
                from sentinelai.bedrock_model import BedrockModel

                model = BedrockModel(model=args.model, inference_scope=args.inference_scope)
            result = evaluate_investigations(model, compare_fixed=args.compare_fixed, suite=args.suite)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print_investigation_evaluation(result)
            rules = result["rules"]
            if any(rules[metric] != rules["total"] for metric in (
                "findings_correct", "evidence_correct", "checks_correct",
            )):
                return 1
            if result["blocked_reason"] is not None:
                return 1
            for strategy in ("agent", "fixed"):
                score = result[strategy]
                if score is not None and (
                    score["findings_preserved"] != score["evaluated"] or score["unsupported_citations"]
                ):
                    return 1
            if args.require_quality and not passes_quality_gate(result):
                return 1
            return 0
        if args.command == "guidance":
            corpus = load_corpus()
            if args.hybrid:
                from sentinelai.embeddings import MiniLMEmbedder
                from sentinelai.hybrid_guidance import HybridGuidance

                result = HybridGuidance(corpus, MiniLMEmbedder().encode).search(args.release, args.query)
            else:
                result = search_guidance(corpus, args.release, args.query)
            if args.json:
                print(result.model_dump_json(indent=2))
            else:
                print(f"FMC {result.release} · Cisco guidance corpus {result.corpus_version}")
                if result.reason == "unsupported_release":
                    print("The bundled corpus has no guidance for this release.")
                elif result.reason == "insufficient_overlap":
                    print("No bundled passage had enough matching terms.")
                elif result.reason == "insufficient_relevance":
                    print("No bundled passage met the keyword or embedding relevance cutoff.")
                for match in result.matches:
                    passage = match.passage
                    print(f"\n[{passage.id}] {passage.title}")
                    print(passage.text)
                    print(f"Cisco source · {passage.source_section} · {passage.source_url}")
                    if match.cosine_similarity is not None:
                        print(f"Embedding cosine similarity · {match.cosine_similarity:.3f}")
            return 0
        if args.command == "eval-guidance":
            corpus = load_corpus()
            result = evaluate_guidance(corpus)
            if args.compare:
                from sentinelai.embeddings import MiniLMEmbedder
                from sentinelai.hybrid_guidance import MIN_COSINE_SIMILARITY, RRF_OFFSET, HybridGuidance

                embedder = MiniLMEmbedder()
                hybrid = evaluate_guidance(corpus, HybridGuidance(corpus, embedder.encode).search)
                if args.json:
                    print(json.dumps({
                        "embedding_model": embedder.model_name,
                        "embedding_revision": embedder.revision,
                        "min_cosine_similarity": MIN_COSINE_SIMILARITY,
                        "rrf_offset": RRF_OFFSET,
                        "keyword": result,
                        "hybrid": hybrid,
                    }, indent=2))
                else:
                    print(f"Keyword baseline · {result['total']} labeled queries")
                    print_guidance_metrics(result)
                    print(f"\nHybrid · {embedder.model_name} · cosine cutoff {MIN_COSINE_SIMILARITY:g}")
                    print_guidance_metrics(hybrid)
                    for keyword_case, hybrid_case in zip(result["cases"], hybrid["cases"], strict=True):
                        if keyword_case["passed"] != hybrid_case["passed"]:
                            before = ", ".join(keyword_case["retrieved_ids"]) or "abstained"
                            after = ", ".join(hybrid_case["retrieved_ids"]) or "abstained"
                            print(f"{keyword_case['id']} · keyword {before} · hybrid {after}")
                return 0 if hybrid["passed"] == hybrid["total"] else 1
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                for row in result["cases"]:
                    status = "PASS" if row["passed"] else "FAIL"
                    print(f"{status}\t{row['id']}\t{', '.join(row['retrieved_ids']) or row['reason']}")
                print_guidance_metrics(result)
            return 0 if result["passed"] == result["total"] else 1
        if args.command == "alerts":
            print_alerts(load_log(args.file, input_format=args.input_format), args.sid)
            return 0
        if args.command in {"checklist", "investigate", "mcp"}:
            try:
                window = RunWindow(start=args.start, end=args.end)
            except ValidationError as error:
                issue = error.errors(include_input=False, include_context=False)[0]
                field = " ".join(str(part) for part in issue["loc"]) or "run window"
                raise InputError(f"{field}: {issue['msg']}") from error
            records = load_log(args.file, input_format=args.input_format)
            run = run_checklist(load_checklist(args.checklist), records, window)
            if args.command in {"investigate", "mcp"}:
                case_result = next((item for item in run.cases if item.case_id == args.case_id), None)
                if case_result is None:
                    raise InputError("Choose a case ID from the checklist")
                if args.command == "mcp":
                    import asyncio

                    from sentinelai.case_evidence import CaseEvidenceLookup

                    try:
                        from sentinelai.mcp_server import serve_case_evidence
                    except ImportError:
                        raise InputError("Install the MCP SDK with pip install -r requirements-mcp.txt") from None
                    asyncio.run(serve_case_evidence(CaseEvidenceLookup(case_result, records)))
                    return 0

                from sentinelai.bedrock_model import BedrockModel
                from sentinelai.investigation import InvestigationCheckpoint, checkpoint_fingerprint, run_investigation

                corpus = load_corpus()
                model = BedrockModel(model=args.model, inference_scope=args.inference_scope)
                inputs = (case_result, records, corpus, args.release, model)
                if args.pause_after_lookup is not None or args.resume_from is not None:
                    from sentinelai.checkpoint_store import claim_checkpoint, finish_checkpoint, new_checkpoint, read_checkpoint

                    context = checkpoint_fingerprint(
                        case_result, records, corpus, args.release, model.model_name, run.checklist_sha256, run.window,
                    )
                    if args.resume_from is not None:
                        payload = read_checkpoint(args.resume_from)
                        try:
                            checkpoint = InvestigationCheckpoint.model_validate_json(payload)
                        except ValidationError:
                            raise InputError("The investigation checkpoint has an invalid format") from None
                        result = run_investigation(
                            *inputs, checkpoint_context=context, resume_from=checkpoint,
                            claim_resume=lambda: claim_checkpoint(args.resume_from, payload),
                        )
                        finish_checkpoint(args.resume_from, payload)
                    else:
                        with new_checkpoint(args.pause_after_lookup) as save:
                            result = run_investigation(*inputs, checkpoint_context=context)
                            if result.checkpoint is not None:
                                save(result.checkpoint.model_dump_json())
                else:
                    result = run_investigation(*inputs)
                if args.trace_only:
                    print(result.trace().model_dump_json(indent=2))
                elif args.json:
                    print(result.model_dump_json(indent=2))
                elif result.mode == "paused":
                    print(f"Saved checkpoint to {args.pause_after_lookup}")
                    print(f"Trace {result.trace_id} · lookup completed · handoff pending")
                else:
                    if result.case.policy_check is not None:
                        print_policy_check(result.case.policy_check, result.case.case_id)
                    else:
                        print(f"{result.case.case_id}: {display_status(result.case.status)}")
                    print(f"Investigation · {display_status(result.mode)} · {result.model} · {result.reason.replace('_', ' ')}")
                    print(f"Next check: {result.next_check}")
                    for reference in result.case.evidence:
                        print(f"  Evidence [{reference.id}, {reference.location}]")
                    for passage in result.guidance:
                        print(f"  Cisco guidance [{passage.id}] {passage.title} · {passage.source_url}")
                    for trace_step in result.steps:
                        print(f"  {trace_step.name} · {trace_step.status} · {trace_step.elapsed_ms} ms")
                    usage = result.usage
                    if usage.model_calls:
                        print(f"  Usage reported for {usage.calls_with_usage}/{usage.model_calls} model attempts "
                              f"· {usage.input_tokens} reported input tokens · {usage.output_tokens} reported output tokens")
                return 0
            if args.json:
                print(run.model_dump_json(indent=2))
            else:
                print_checklist_run(run)
            return 0 if all(case.status == PolicyStatus.PASS for case in run.cases) else 1
        if args.case:
            case = load_cases().get(args.case)
            if case is None:
                raise InputError("Choose a case ID from the list command")
            records = case.evidence()
            alert_id = args.alert or case.alert_id
        else:
            records = load_log(args.file, input_format=args.input_format)
            if len(records) > 1 and args.alert is None:
                raise InputError("Run 'sentinelai alerts' with the same --file and --input-format, then use --alert with the record ID")
            alert_id = args.alert or "r001"
        report = investigate(records, alert_id, expected_snort=args.expect_snort)
        policy_check = None
        if args.expect_snort is not None or args.expect_connection is not None:
            policy_check = check_policy(report, expected_snort=args.expect_snort,
                                        expected_connection=args.expect_connection)
    except ModuleNotFoundError as error:
        if error.name not in {"langgraph", "langsmith", "langchain_aws", "botocore", "boto3"}:
            raise
        parser.error("Install the agent dependencies with pip install -r requirements-agent.txt")
    except (InputError, OSError) as error:
        parser.error(str(error))
    if args.json:
        output = report.model_dump(mode="json")
        if policy_check is not None:
            output["policy_check"] = policy_check.model_dump(mode="json")
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        print_report(report)
        if policy_check is not None:
            print_policy_check(policy_check)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
