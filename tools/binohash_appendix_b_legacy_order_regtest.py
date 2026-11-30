#!/usr/bin/env python3
"""Check distinct-key Appendix B.1 selection in a funded pinned-Core legacy spend."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from core_regtest import RELEASE, ROOT, START_TIME, Node, core_binary, consensus_check, transaction
from tapscript_csv_regtest import generate as csv_generate

GENERATOR = "binohash_appendix_b_legacy_order"
COMPILER_COMMIT = "124b561ed75ac3ec4c6ad99207d8dcdd3bc67180"
ZERO_TXID = "00" * 32
INPUT_VALUE = 1_000_000
FUNDING_FEE = 10_000
POLICY_REJECTION = "mempool-script-verify-flag-failed (Signature is found in scriptCode)"
CONSENSUS_REJECTION = ("TestBlockValidity failed: block-script-verify-flag-failed "
                       "(Script evaluated without error but finished with a false/empty top stack element), input 1 of ")


def generate(funding_txid, destination_script):
    raw = subprocess.check_output(
        ["cargo", "run", "--locked", "--quiet", "--example", GENERATOR,
         "--", funding_txid, destination_script], cwd=ROOT)
    return json.loads(raw)


def run(node, report):
    mining, _ = csv_generate()
    if (mining["expected_bitcoin_core_version"] != RELEASE["version"] or
            mining["expected_bitcoin_core_commit"] != RELEASE["commit"]):
        raise RuntimeError("Pinned mining-address source changed Core version")
    address = mining["mining_address"]
    destination = node.rpc("validateaddress", address)["scriptPubKey"]
    if destination != mining["destination_script_pubkey_hex"]:
        raise RuntimeError("Core and mining-address generator disagree")
    base = generate(ZERO_TXID, destination)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
    packages = [package for package in metadata["packages"]
                if package["name"] == "bitcoin-script"]
    if (len(packages) != 1 or
            any(base["compiler"].get(key) != packages[0][key]
                for key in ("name", "version", "source")) or
            base["compiler"].get("commit") != COMPILER_COMMIT or
            base["compiler"].get("policy") !=
            "ScriptCompilation::compile_with_policy"):
        raise RuntimeError("Compiled script compiler differs from resolved Cargo graph")
    if (base["experiment"] != "binohash-appendix-b-legacy-distinct-key-order" or
            base["input_value_sat"] != INPUT_VALUE or
            base["selected_indices"] != [0, 2] or
            base["selector_items_bottom_to_top"] != [1, 0] or
            base["puzzle_signature_bytes"] <= 55 or
            base["redeem_script_bytes"] > 520 or
            len(base["pool_pubkeys_hex"]) != 3 or
            len(set(base["pool_pubkeys_hex"])) != 3):
        raise RuntimeError("Distinct-key fixture shape changed")

    blocks = node.rpc("generatetoaddress", 101, address)
    coinbase = node.rpc("getblock", blocks[0], 2)["tx"][0]
    coin = next(output for output in coinbase["vout"]
                if output["scriptPubKey"]["hex"] == destination)
    funding = transaction(
        coinbase["txid"], coin["n"], [b"\x51"],
        [(INPUT_VALUE, bytes.fromhex(base["easy_script_pubkey_hex"])),
         (INPUT_VALUE, bytes.fromhex(base["binohash_script_pubkey_hex"])),
         (5_000_000_000 - 2 * INPUT_VALUE - FUNDING_FEE,
          bytes.fromhex(destination))])
    funded = generate(funding["txid"], destination)
    for field in ("compiler", "redeem_script_hex", "easy_script_pubkey_hex",
                  "binohash_script_pubkey_hex", "pool_signatures_hex"):
        if funded[field] != base[field]:
            raise RuntimeError(f"Funding changed fixed fixture field {field}")
    if node.rpc("sendrawtransaction", funding["hex"]) != funding["txid"]:
        raise RuntimeError("Funding transaction identity changed")
    funding_block = node.rpc("generatetoaddress", 1, address)[0]
    if funding["txid"] not in node.rpc("getblock", funding_block)["tx"]:
        raise RuntimeError("Funding transaction was not confirmed")

    for name in ("wrong_key_order", "valid"):
        tx = funded[name]
        decoded = node.rpc("decoderawtransaction", tx["hex"])
        if (decoded["txid"] != tx["txid"] or decoded["weight"] != tx["weight"] or
                len(decoded["vin"]) != 2 or len(decoded["vout"]) != 1 or
                [len(vin["scriptSig"]["hex"]) // 2 for vin in decoded["vin"]] !=
                tx["script_sig_bytes"]):
            raise RuntimeError(f"Core and Rust transaction shape differ for {name}")
    wrong = consensus_check(node, address, funded["wrong_key_order"])
    if not rejection_matches(wrong, funded["wrong_key_order"]["txid"]):
        raise RuntimeError("Swapped-key control did not fail legacy Script validation")
    policy = node.rpc("testmempoolaccept", [funded["valid"]["hex"]])[0]
    if policy.get("allowed") is not False or policy.get("reject-reason") != POLICY_REJECTION:
        raise RuntimeError("Unexpected policy result for valid selected spend")
    valid = consensus_check(node, address, funded["valid"])
    if valid.get("accepted") is not True:
        raise RuntimeError("Distinct-key selected spend did not pass Core consensus")
    report.update({
        "fixture": {key: base[key] for key in (
            "compiler", "redeem_script_bytes", "redeem_script_hex", "puzzle_signature_bytes",
            "pool_pubkeys_hex", "pool_signatures_hex", "selected_indices",
            "selector_items_bottom_to_top")},
        "funding_transaction": funding,
        "funding_block_hash": funding_block,
        "wrong_key_order": {"transaction": funded["wrong_key_order"], "consensus": wrong},
        "valid": {"transaction": funded["valid"], "policy": policy, "consensus": valid},
    })


def rejection_matches(result, txid):
    return (isinstance(txid, str) and result.get("accepted") is False and
            result.get("rpc_code") == -25 and
            result.get("reason", "").startswith(CONSENSUS_REJECTION + txid))


def report_passed(report):
    if ("infrastructure_error" in report or report.get("schema_version") != 1 or
            report.get("experiment") != "funded-binohash-appendix-b-legacy-distinct-key-order" or
            report.get("bitcoin_core", {}).get("commit") != RELEASE["commit"] or
            report.get("validated_instance", {}).get("deployment_class") != "consensus-validated" or
            report.get("production_55_byte_profile", {}).get("deployment_class") != "unclassified" or
            report.get("validated_instance", {}).get("puzzle_signature_bytes") != 72 or
            report.get("production_55_byte_profile", {}).get("puzzle_signature_bytes") != 55):
        return False
    fixture = report.get("fixture", {})
    valid = report.get("valid", {})
    wrong = report.get("wrong_key_order", {})
    good_tx = valid.get("transaction", {})
    bad_tx = wrong.get("transaction", {})
    if (fixture.get("puzzle_signature_bytes") != 72 or
            fixture.get("compiler", {}).get("commit") != COMPILER_COMMIT or
            fixture.get("compiler", {}).get("policy") !=
            "ScriptCompilation::compile_with_policy" or
            fixture.get("compiler", {}).get("source", "").rpartition("#")[2] !=
            COMPILER_COMMIT or
            fixture.get("redeem_script_bytes", 521) > 520 or
            fixture.get("selected_indices") != [0, 2] or
            fixture.get("selector_items_bottom_to_top") != [1, 0] or
            len(fixture.get("pool_pubkeys_hex", [])) != 3 or
            len(set(fixture.get("pool_pubkeys_hex", []))) != 3 or
            len(fixture.get("pool_signatures_hex", [])) != 3 or
            not rejection_matches(wrong.get("consensus", {}), bad_tx.get("txid")) or
            valid.get("consensus", {}).get("accepted") is not True or
            valid.get("policy", {}).get("allowed") is not False or
            valid.get("policy", {}).get("reject-reason") != POLICY_REJECTION or
            valid.get("policy", {}).get("txid") != good_tx.get("txid") or
            good_tx.get("txid") == bad_tx.get("txid") or
            good_tx.get("script_sig_bytes") != bad_tx.get("script_sig_bytes") or
            len(good_tx.get("script_sig_bytes", [])) != 2 or
            good_tx.get("script_sig_bytes", [0, 0])[1] > 1650):
        return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-core", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "target/core-regtest")
    parser.add_argument("--output", type=Path, default=ROOT / "target/binohash-appendix-b-legacy-order-v30.3.json")
    args = parser.parse_args()
    report = {
        "schema_version": 1,
        "experiment": "funded-binohash-appendix-b-legacy-distinct-key-order",
        "initial_mocktime": START_TIME,
        "scope": "One n=3,t=2 funded legacy P2SH spend selects distinct A,C signatures and keys through the corrected Appendix B.1 stack route; a swapped-key control must fail. The puzzle-size check is adapted to the real signature length. No 55-byte puzzle, pinning, two-round protocol, or security claim.",
        "validated_instance": {"n": 3, "t": 2, "puzzle_signature_bytes": 72,
                               "evidence_level": "differentially-validated",
                               "deployment_class": "consensus-validated",
                               "policy_result": "rejected: CONST_SCRIPTCODE"},
        "production_55_byte_profile": {"puzzle_signature_bytes": 55,
                                       "deployment_class": "unclassified"},
    }
    try:
        binary, provenance = core_binary(args.cache_dir.resolve(), args.download_core)
        report["bitcoin_core"] = provenance
        with tempfile.TemporaryDirectory(prefix="bitcoin-lab-binohash-appendix-legacy-") as directory:
            node = Node(binary, Path(directory))
            try:
                node.ready()
                report["node_options"] = node.options
                run(node, report)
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
