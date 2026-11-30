#!/usr/bin/env python3
"""Validate compact Appendix B.1 key/signature routing in pinned legacy Core."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import binohash_appendix_b_legacy_order_regtest as baseline
from core_regtest import RELEASE, ROOT, START_TIME, Node, core_binary


def report_passed(report):
    fixture = report.get("fixture", {})
    return (baseline.report_passed(report) and
            report.get("routing_layout") == "pre-loop-dummy-adjusted-depths" and
            fixture.get("redeem_script_bytes") == 363 and
            report.get("valid", {}).get("transaction", {}).get("weight") == 2672)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-core", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "target/core-regtest")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "target/binohash-appendix-b-compact-order-v30.3.json")
    args = parser.parse_args()
    baseline.GENERATOR = "binohash_appendix_b_compact_order"
    report = {
        "schema_version": 1,
        "experiment": "funded-binohash-appendix-b-legacy-distinct-key-order",
        "routing_layout": "pre-loop-dummy-adjusted-depths",
        "initial_mocktime": START_TIME,
        "scope": "One n=3,t=2 funded P2SH legacy spend checks compact pre-loop-dummy routing with distinct A,C signatures and keys. Test-only 72-byte puzzle-size predicate; no 55-byte puzzle, pinning, two-round composition, or security claim.",
        "validated_instance": {
            "n": 3, "t": 2, "puzzle_signature_bytes": 72,
            "evidence_level": "differentially-validated",
            "deployment_class": "consensus-validated",
            "policy_result": "rejected: CONST_SCRIPTCODE",
        },
        "production_55_byte_profile": {
            "puzzle_signature_bytes": 55,
            "deployment_class": "unclassified",
        },
    }
    try:
        binary, provenance = core_binary(args.cache_dir.resolve(), args.download_core)
        report["bitcoin_core"] = provenance
        with tempfile.TemporaryDirectory(prefix="bitcoin-lab-binohash-compact-") as directory:
            node = Node(binary, Path(directory))
            try:
                node.ready()
                report["node_options"] = node.options
                baseline.run(node, report)
            finally:
                node.close()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report["infrastructure_error"] = str(error)
        print(f"ERROR: {error}", file=sys.stderr)
    report["run_passed"] = report_passed(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"Report: {args.output}", file=sys.stderr)
    return 0 if report["run_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
