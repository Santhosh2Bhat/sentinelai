"""CLI integration for bounded policy investigations and explicit run recovery."""

import json
from pathlib import Path

from sentinelai.records import InputError


COMMANDS = {"investigate-policy", "eval-policy", "policy-run-status", "recover-policy-run"}


def configure_commands(commands) -> None:
    investigate = commands.add_parser("investigate-policy", help="Investigate policy exports with bounded adaptive evidence reads")
    investigate.add_argument("--example", help="Case ID from the synthetic development suite")
    investigate.add_argument("--checklist", type=Path)
    investigate.add_argument("--file", type=Path)
    investigate.add_argument("--start")
    investigate.add_argument("--end")
    investigate.add_argument("--case-id")
    investigate.add_argument("--release")
    investigate.add_argument("--context", type=Path, help="Typed policy snapshot and deployment history JSON")
    investigate.add_argument("--input-format", choices=("normalized", "ftd-syslog"), default="normalized")
    investigate.add_argument("--run-state", required=True, type=Path, help="Private local SQLite journal; new unless --resume")
    investigate.add_argument("--resume", action="store_true", help="Resume a matching run or return its cached result")
    investigate.add_argument("--strategy", choices=("adaptive", "fixed"), default="adaptive")
    evaluation = commands.add_parser("eval-policy", help="Score frozen adaptive policy cases; offline reference by default")
    evaluation.add_argument("--suite", choices=("dev", "holdout", "validation"), default="dev")
    evaluation.add_argument("--bedrock", action="store_true", help="Use metered Claude calls instead of the offline reference controller")
    evaluation.add_argument("--adaptive-only", action="store_true", help="Omit the fixed collector comparison")
    evaluation.add_argument("--run-directory", type=Path, help="New private directory for fresh per-case journals")
    evaluation.add_argument("--require-quality", action="store_true", help="Require all outcome, evidence, and abstention checks")
    for command in (investigate, evaluation):
        command.add_argument("--model", choices=("opus-5.5", "haiku-4.5"), default="opus-5.5")
        command.add_argument("--inference-scope", choices=("us", "global"), default="us")
        command.add_argument("--json", action="store_true")
    status = commands.add_parser("policy-run-status", help="Read run metadata without exposing case state or calling a model")
    recover = commands.add_parser("recover-policy-run", help="Acknowledge an uncertain provider request before an explicit resume")
    for command in (status, recover):
        command.add_argument("--run-state", required=True, type=Path)
    recover.add_argument("--acknowledge-possible-repeat", action="store_true")
    recover.add_argument("--note", required=True, help="Operator reconciliation note, retained only in the private journal")


def _inputs(args):
    from sentinelai.checklist import RunWindow, load_checklist, run_checklist
    from sentinelai.policy_context import load_policy_context
    from sentinelai.records import load_log

    explicit = (args.checklist, args.file, args.start, args.end, args.case_id, args.release, args.context)
    if args.example:
        if any(value is not None for value in explicit) or args.input_format != "normalized":
            raise InputError("--example cannot be combined with custom case inputs")
        from sentinelai.adaptive_evaluation import load_policy_suite, prepare_policy_case
        dataset, _, _ = load_policy_suite("dev")
        item = next((row for row in dataset.cases if row.id == args.example), None)
        if item is None:
            raise InputError("Choose a case ID from the synthetic adaptive development suite")
        case, records = prepare_policy_case(item, dataset.window)
        return case, records, item.context, item.release
    if any(value is None for value in explicit):
        raise InputError("Supply --example or all checklist, file, start, end, case-id, release, and context inputs")
    records = load_log(args.file, input_format=args.input_format)
    run = run_checklist(load_checklist(args.checklist), records, RunWindow(start=args.start, end=args.end))
    case = next((item for item in run.cases if item.case_id == args.case_id), None)
    if case is None:
        raise InputError("The selected case is not in the checklist")
    return case, records, load_policy_context(args.context), args.release


def execute(args) -> int:
    from sentinelai.adaptive_run_store import RunJournal

    if args.command in {"policy-run-status", "recover-policy-run"}:
        journal = RunJournal(args.run_state)
        snapshot = journal.read()
        if args.command == "recover-policy-run":
            snapshot = journal.reconcile(snapshot.context_sha256, args.note, args.acknowledge_possible_repeat)
        print(json.dumps(snapshot.metadata(), indent=2))
        return 0
    if args.command == "eval-policy":
        from sentinelai.adaptive_evaluation import evaluate_policy
        model = None
        if args.bedrock:
            from sentinelai.bedrock_model import BedrockModel
            model = BedrockModel(model=args.model, inference_scope=args.inference_scope)
        elif args.inference_scope != "us" or args.model != "opus-5.5":
            raise InputError("Model and global routing selection require --bedrock on eval-policy")
        report = evaluate_policy(
            model, suite=args.suite, compare_fixed=not args.adaptive_only, journal_directory=args.run_directory,
        )
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Policy suite {report['suite']} · {report['execution']} · {report['model']}")
            for strategy in ("fixed", "adaptive"):
                row = report[strategy]
                if row is not None:
                    print(f"{strategy}: outcomes {row['outcomes_correct']}/{row['evaluated']} · "
                          f"evidence {row['evidence_covered']}/{row['evaluated']} · reads {row['reads']} · "
                          f"model calls {row['model_calls']} · input/output tokens {row['input_tokens']}/{row['output_tokens']}")
            print("Quality gate:", "PASS" if report["quality_passed"] else "FAIL")
            if report["blocked_reason"] is not None:
                print("Blocked:", report["blocked_reason"])
                for issue in report.get("oracle_issues", ()):
                    print(f"  {issue['case_id']}: {issue['reason']}")
        return 0 if report["blocked_reason"] is None and (report["quality_passed"] or not args.require_quality) else 1

    from sentinelai.adaptive_investigation import adaptive_fingerprint, run_adaptive_investigation
    from sentinelai.adaptive_run_store import JournalSession
    from sentinelai.bedrock_model import BedrockModel
    from sentinelai.guidance import load_corpus

    case, records, context, release = _inputs(args)
    corpus = load_corpus()
    model = BedrockModel(model=args.model, inference_scope=args.inference_scope)
    fingerprint = adaptive_fingerprint(case, records, corpus, release, context, model.model_name, strategy=args.strategy)
    journal = RunJournal(args.run_state)
    if not args.resume:
        journal.create(fingerprint, {}, model.model_name)
    lease = journal.claim(fingerprint)
    if lease.snapshot.status == "completed" and lease.snapshot.result is None:
        raise InputError("The completed run has no cached result")
    result = run_adaptive_investigation(
        case, records, corpus, release, model, context, strategy=args.strategy,
        journal=JournalSession(journal, lease),
    )
    payload = result.model_dump(mode="json")
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Outcome: {payload['outcome'].replace('_', ' ').upper()}")
        print(f"Mode: {payload['mode']} · {payload['reason']}")
        print("Sources:", ", ".join(payload["event_ids"] + payload["artifact_ids"] + payload["guidance_ids"]))
        print("Next check:", payload["next_check"])
        usage = payload["usage"]
        print(f"Usage: {usage['model_calls']} attempts; {usage['calls_with_usage']} with reported usage; "
              f"{usage['input_tokens']} input / {usage['output_tokens']} output tokens")
        print("Run:", payload["run_id"])
    return 0 if payload["mode"] != "fallback" else 1
