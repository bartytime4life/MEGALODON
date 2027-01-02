"""Read-only CLI for reference data, detector checks and hypothetical workload."""

from __future__ import annotations

import argparse
import json
import os

from .alert_workload import MAX_POPULATION, RATE_SCALE, UNITS, project_alert_workload
from .detector_registry import registry_document
from .reference import (
    ReferenceDataError,
    corpus_evidence_report,
    evaluate_corpus,
    load_iana,
    lookup_port,
    lookup_protocol,
)

# The accuracy module is loaded only when asked for; a test keeps this the same as its BUNDLED_CORPORA.
BUNDLED_CORPORA = ("labelled-v1", "labelled-slow-v1", "labelled-network-v1", "labelled-network-v2")


def _failure(error: str) -> dict[str, object]:
    return {
        "schema": "reference-operation-error-v1",
        "status": "failed",
        "error": error,
        "network_access_performed": False,
        "persistence_status": "not_attempted",
        "action_status": "not_attempted",
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, json.dumps(_failure("INVALID_ARGUMENTS"), sort_keys=True) + "\n")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate assumption")
        setattr(namespace, self.dest, values)


def _bounded_decimal(value: str, minimum: int, maximum: int) -> int:
    # Bound before int conversion, and admit only canonical ASCII decimals.
    if (
        not 1 <= len(value) <= len(str(maximum))
        or not value.isascii()
        or not value.isdecimal()
        or (len(value) > 1 and value[0] == "0")
    ):
        raise argparse.ArgumentTypeError("invalid assumption")
    number = int(value)
    if not minimum <= number <= maximum:
        raise argparse.ArgumentTypeError("invalid assumption")
    return number


def _population(value: str) -> int:
    return _bounded_decimal(value, 1, MAX_POPULATION)


def _rate(value: str) -> int:
    return _bounded_decimal(value, 0, RATE_SCALE)


def _unit(value: str) -> str:
    if len(value) > 13 or value not in UNITS:
        raise argparse.ArgumentTypeError("invalid unit")
    return value


def _port(value: str) -> int:
    if not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= 65_535:
        raise argparse.ArgumentTypeError("invalid port")
    return int(value)


def _protocol_number(value: str) -> int:
    if not value.isascii() or not value.isdecimal() or not 0 <= int(value) <= 255:
        raise argparse.ArgumentTypeError("invalid protocol number")
    return int(value)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="megalodon-evaluate",
        description="Offline reference context, synthetic checks and hypothetical alert workload.",
        allow_abbrev=False,
    )
    groups = parser.add_subparsers(dest="group", required=True)

    reference = groups.add_parser("reference", allow_abbrev=False)
    reference_commands = reference.add_subparsers(dest="operation", required=True)
    reference_commands.add_parser("verify", allow_abbrev=False)
    port = reference_commands.add_parser("port", allow_abbrev=False)
    port.add_argument("transport", choices=("tcp", "udp", "sctp", "dccp"))
    port.add_argument("port", type=_port)
    protocol = reference_commands.add_parser("protocol", allow_abbrev=False)
    protocol.add_argument("number", type=_protocol_number)

    corpus = groups.add_parser("corpus", allow_abbrev=False)
    corpus.add_argument("--scenario")

    groups.add_parser("detectors", allow_abbrev=False, help="Describe the three fixed rules.")
    report = groups.add_parser(
        "corpus-report", allow_abbrev=False,
        help="Synthetic evidence report; requires caller-declared Git commit and tree.",
    )
    report.add_argument("--source-commit", required=True, action=_Once)
    report.add_argument("--source-tree", required=True, action=_Once)
    report.add_argument("--scenario", action=_Once)

    shadow = groups.add_parser(
        "shadow-impact", allow_abbrev=False,
        help="Preview potential disruption on bundled synthetic cases only.",
    )
    shadow.add_argument("--source-commit", required=True, action=_Once)
    shadow.add_argument("--source-tree", required=True, action=_Once)

    accuracy = groups.add_parser(
        "accuracy-receipt", allow_abbrev=False,
        help="Labelled offline accuracy receipt per rule; synthetic unless --corpus names one.",
    )
    accuracy.add_argument("--source-commit", required=True, action=_Once)
    accuracy.add_argument("--source-tree", required=True, action=_Once)
    accuracy.add_argument("--corpus", action=_Once,
                          help="A labelled corpus directory; the bundled synthetic corpus when omitted.")
    accuracy.add_argument("--bundled", action=_Once, choices=BUNDLED_CORPORA,
                          help="Which bundled synthetic corpus to replay (default labelled-v1); not with --corpus.")
    accuracy.add_argument("--out", action=_Once,
                          help="Write the receipt into this existing directory under a new name.")

    proposal = groups.add_parser(
        "threshold-propose", allow_abbrev=False,
        help="Propose one count rule's threshold from the tail of normal traffic; never changes a setting.",
    )
    proposal.add_argument("--rule", required=True, action=_Once,
                          choices=("PORT_SCAN", "SLOW_SCAN", "DATA_EXFILTRATION"))
    proposal.add_argument("--corpus", action=_Once, help="The labelled corpus to tune on (its negative cases).")
    proposal.add_argument("--bundled", action=_Once, choices=BUNDLED_CORPORA,
                          help="A bundled synthetic corpus to tune on instead; not with --corpus.")
    proposal.add_argument("--days-per-alert", type=lambda value: _bounded_decimal(value, 1, 3650), action=_Once,
                          help="Target: at most one false alert per this many days of such traffic (default 30).")
    proposal.add_argument("--held-out", action=_Once,
                          help="A different labelled corpus: replay the current and proposed value on it.")
    proposal.add_argument("--held-out-bundled", action=_Once, choices=BUNDLED_CORPORA)
    proposal.add_argument("--source-commit", action=_Once, help="Needed with a held-out corpus.")
    proposal.add_argument("--source-tree", action=_Once, help="Needed with a held-out corpus.")

    groups.add_parser(
        "adversary-replay", allow_abbrev=False,
        help="Replay documented ARTEX scan and fuzz pacing through the default rules; synthetic, offline.",
    )

    groups.add_parser(
        "artex-rehearsal", allow_abbrev=False,
        help=("Rehearse two traps, one address to call home at and one call home on made-up data; offline, no alert. "
              "Exit 1 if an answer is not the expected one."),
    )

    artex = groups.add_parser(
        "artex-triage", allow_abbrev=False,
        help=("Map an ARTEX findings export (JSON or CSV) to cited defensive actions, or say what a proof file or "
              "a saved replay result holds; offline, UNBOUND. Runs no script and sends no request."),
    )
    artex.add_argument("export")
    artex.add_argument("--view", choices=("report", "model-context", "prompt", "html"),
                       action=_Once)
    artex_answer = groups.add_parser(
        "artex-check-answer", allow_abbrev=False,
        help=("Keep only the parts of a local model's answer whose citations exist for this export, and check "
              "that it covers every urgent group, most urgent first. Exit 0 verified, 3 incomplete or "
              "misordered, 1 rejected, 2 unreadable input."),
    )
    artex_answer.add_argument("export")
    artex_answer.add_argument("answer")

    groups.add_parser("cadence-scope", allow_abbrev=False,
                      help="Compare synthetic execution and job evidence for five connection starts.")
    layered = groups.add_parser(
        "layered-report", allow_abbrev=False,
        help="Bundled synthetic layered-review evaluation; no live data or actions.",
    )
    layered.add_argument("--source-commit", required=True, action=_Once)
    layered.add_argument("--source-tree", required=True, action=_Once)
    layered.add_argument("--repeats", type=lambda value: _bounded_decimal(value, 2, 10), action=_Once)
    layered.add_argument("--benchmark", action="store_true")

    workload = groups.add_parser(
        "base-rate",
        allow_abbrev=False,
        help="Project hypothetical alert burden; does not measure detector accuracy.",
    )
    workload.add_argument(
        "--population", type=_population, required=True, action=_Once,
        help="Number of hypothetical evaluation units (1..1000000000).",
    )
    workload.add_argument("--unit", type=_unit, choices=UNITS, required=True, action=_Once)
    for option, help_text in (
        ("--prevalence-ppm", "Condition-present share of all units"),
        ("--sensitivity-ppm", "Alert share of condition-present units"),
        ("--false-positive-ppm", "Alert share of condition-absent units"),
    ):
        workload.add_argument(
            option, type=_rate, required=True, action=_Once,
            help=f"{help_text}, in parts per million (0..1000000).",
        )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.group == "detectors":
            result = registry_document()
        elif args.group == "cadence-scope":
            from .cadence_scope_evaluation import cadence_scope_report
            result = cadence_scope_report()
        elif args.group == "layered-report":
            from .layered_evaluation import evaluate_layered
            result = evaluate_layered(source_commit=args.source_commit, source_tree=args.source_tree,
                                      repeats=args.repeats if args.repeats is not None else 3,
                                      benchmark=args.benchmark)
        elif args.group in {"artex-triage", "artex-check-answer"}:
            from . import artex_findings as artex
            try:
                export = artex.read_export(args.export)
                answer = artex.read_export(args.answer) if args.group == "artex-check-answer" else b""
                # The export comes from tested targets. Once its bytes are in memory, a command-line run limits
                # itself to reading its own installation, so a parser bug cannot open the user's files. A call
                # from another program (argv given) is left alone: the limit could not be lifted afterwards.
                confinement = None
                if argv is None and os.environ.get("MEGALODON_READ_CONFINEMENT", "1") != "0":
                    from .read_confinement import restrict
                    confinement = restrict()
                from . import artex_proof
                if (proof := artex_proof.review(export)) is not None:
                    if args.group == "artex-check-answer" or args.view in {"model-context", "prompt"}:
                        raise artex.ArtexInputError("PROOF_NOT_FOR_A_MODEL")
                    if args.view == "html":
                        print(artex_proof.html(proof, confinement))
                        return 0
                    if confinement is not None:
                        proof = {**proof, "process_confinement": confinement}
                    print(json.dumps(proof, sort_keys=True))
                    return 0
                report = artex.triage(export)
                if args.group == "artex-check-answer":
                    if len(answer) > artex.MAX_ANSWER_BYTES:
                        raise artex.ArtexInputError("ANSWER_TOO_LARGE")
                    result = artex.check_answer(answer.decode("utf-8", "replace"),
                                                artex.model_context(report))
                    if confinement is not None:
                        result = {**result, "process_confinement": confinement}
                    print(json.dumps(result, sort_keys=True))
                    return artex.ANSWER_EXIT_CODES[result["status"]]
                elif args.view == "html":
                    print(artex.evidence_html(report, confinement))
                    return 0
                elif args.view == "prompt":
                    print(artex.model_prompt(artex.model_context(report)))
                    return 0
                else:
                    result = artex.model_context(report) if args.view == "model-context" else report
                    if confinement is not None:
                        result = {**result, "process_confinement": confinement}
            except artex.ArtexInputError as exc:
                print(json.dumps(_failure(exc.code), sort_keys=True))
                return 2
        elif args.group == "artex-rehearsal":
            from .artex_rehearsal import rehearse
            result = rehearse()
            print(json.dumps(result, sort_keys=True))
            return 0 if result["all_as_expected"] else 1
        elif args.group == "adversary-replay":
            from .adversary_replay import replay_all
            result = replay_all()
        elif args.group == "shadow-impact":
            from .accuracy_receipt import AccuracyReceiptError
            from .shadow_impact import shadow_impact
            try:
                result = shadow_impact(source_commit=args.source_commit, source_tree=args.source_tree)
            except AccuracyReceiptError as exc:
                print(json.dumps(_failure(str(exc)), sort_keys=True))
                return 2
        elif args.group == "threshold-propose":
            from .accuracy_receipt import AccuracyReceiptError
            from .threshold_proposal import ThresholdProposalError, propose
            try:
                result = propose(args.rule, corpus=args.corpus, bundled=args.bundled,
                                 days_per_alert=args.days_per_alert or 30, held_out=args.held_out,
                                 held_out_bundled=args.held_out_bundled, source_commit=args.source_commit,
                                 source_tree=args.source_tree)
            except (AccuracyReceiptError, ThresholdProposalError) as exc:
                print(json.dumps(_failure(str(exc)), sort_keys=True))
                return 2
        elif args.group == "accuracy-receipt":
            from .accuracy_receipt import AccuracyReceiptError, build_receipt, write_receipt
            try:
                result = build_receipt(source_commit=args.source_commit, source_tree=args.source_tree,
                                       corpus=args.corpus, bundled=args.bundled)
                if args.out is not None:
                    result = {**result, "written_to": str(write_receipt(result, args.out))}
            except AccuracyReceiptError as exc:
                print(json.dumps(_failure(str(exc)), sort_keys=True))
                return 2
        elif args.group == "corpus-report":
            result = corpus_evidence_report(
                source_commit=args.source_commit, source_tree=args.source_tree,
                scenario_id=args.scenario,
            )
        elif args.group == "base-rate":
            result = project_alert_workload(
                population=args.population, unit=args.unit,
                prevalence_ppm=args.prevalence_ppm,
                sensitivity_ppm=args.sensitivity_ppm,
                false_positive_ppm=args.false_positive_ppm,
            )
        elif args.group == "reference" and args.operation == "verify":
            result = load_iana().summary()
        elif args.group == "reference" and args.operation == "port":
            result = lookup_port(args.transport, args.port)
        elif args.group == "reference" and args.operation == "protocol":
            result = lookup_protocol(args.number)
        else:
            result = evaluate_corpus(args.scenario)
    except ReferenceDataError as exc:
        print(json.dumps(_failure(str(exc)), sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("all_match", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
