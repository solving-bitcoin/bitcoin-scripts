#!/usr/bin/env python3
"""Check a real 120-signature compact Appendix B pool in pinned legacy Core."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from core_regtest import RELEASE, ROOT, START_TIME, Node, core_binary, consensus_check, transaction
from tapscript_csv_regtest import generate as csv_generate

GENERATOR = "binohash_appendix_b_compact_pool"
COMPILER_COMMIT = "124b561ed75ac3ec4c6ad99207d8dcdd3bc67180"
ZERO_TXID = "00" * 32
INPUT_VALUE = 1_000_000
FUNDING_FEE = 10_000


def generate(funding_txid, destination_script):
    raw = subprocess.check_output(
        ["cargo", "run", "--locked", "--quiet", "--example", GENERATOR,
         "--", funding_txid, destination_script], cwd=ROOT)
    return json.loads(raw)


def rejection_matches(result, txid):
    return (result.get("accepted") is False and result.get("rpc_code") == -25 and
            result.get("reason", "").startswith(
                "TestBlockValidity failed: block-script-verify-flag-failed (") and
            f"input 1 of {txid}" in result.get("reason", ""))


def run(node, report):
    mining, _ = csv_generate()
    if (mining["expected_bitcoin_core_version"] != RELEASE["version"] or
            mining["expected_bitcoin_core_commit"] != RELEASE["commit"]):
        raise RuntimeError("Pinned mining-address source changed Core version")
    address = mining["mining_address"]
    destination = node.rpc("validateaddress", address)["scriptPubKey"]
    if destination != mining["destination_script_pubkey_hex"]:
        raise RuntimeError("Core and mining-address generator disagree")
    template = generate(ZERO_TXID, destination)
    if (template["n"] != 120 or template["t"] != 8 or
            template["locking_script_bytes"] != 4017 or
            template["static_non_push_opcodes"] != 131 or
            template["conditional_core_opcode_charge"] != 140 or
            template["puzzle_signature_bytes"] != 71 or
            template["required_legacy_entry_items"] != 25 or
            template["required_auxiliary_hint_items"] != 16 or
            template["compiler"]["commit"] != COMPILER_COMMIT or
            len(template["pool_signatures_hex"]) != 120 or
            len(set(template["pool_signatures_hex"])) != 120 or
            len(set(template["pool_pubkeys_hex"])) != 120 or
            any(len(bytes.fromhex(sig)) != 9 for sig in template["pool_signatures_hex"])):
        raise RuntimeError("Compact-pool template changed")
    blocks = node.rpc("generatetoaddress", 101, address)
    coinbase = node.rpc("getblock", blocks[0], 2)["tx"][0]
    coin = next(output for output in coinbase["vout"]
                if output["scriptPubKey"]["hex"] == destination)
    funding = transaction(
        coinbase["txid"], coin["n"], [b"\x51"],
        [(INPUT_VALUE, bytes.fromhex(template["easy_script_pubkey_hex"])),
         (INPUT_VALUE, bytes.fromhex(template["locking_script_hex"])),
         (5_000_000_000 - 2 * INPUT_VALUE - FUNDING_FEE,
          bytes.fromhex(destination))])
    funding_block = node.rpc("generateblock", address, [funding["hex"]])["hash"]
    if funding["txid"] not in node.rpc("getblock", funding_block)["tx"]:
        raise RuntimeError("Bare locking script was not funded in block")
    fixture = generate(funding["txid"], destination)
    for key in ("compiler", "locking_script_hex", "locking_script_bytes", "pool_signatures_hex",
                "pool_pubkeys_hex", "easy_script_pubkey_hex"):
        if fixture[key] != template[key]:
            raise RuntimeError(f"Funding changed fixed fixture field {key}")
    for name in ("valid", "alternate_valid", "wrong_key_order", "wrong_opening", "wrong_subset"):
        tx = fixture[name]
        decoded = node.rpc("decoderawtransaction", tx["hex"])
        if (decoded["txid"] != tx["txid"] or decoded["weight"] != tx["weight"] or
                decoded["vsize"] != tx["vsize"] or decoded["size"] != tx["total_bytes"] or
                [len(bytes.fromhex(vin["scriptSig"]["hex"])) for vin in decoded["vin"]] !=
                tx["script_sig_bytes"]):
            raise RuntimeError(f"Core and Rust transaction shape differ for {name}")
    failures = {}
    for name in ("wrong_key_order", "wrong_opening", "wrong_subset"):
        result = consensus_check(node, address, fixture[name])
        if not rejection_matches(result, fixture[name]["txid"]):
            raise RuntimeError(f"{name} did not fail legacy Script at input 1")
        failures[name] = result
    policy = node.rpc("testmempoolaccept", [fixture["valid"]["hex"]])[0]
    if (policy.get("allowed") is not False or
            policy.get("reject-reason") != "bad-txns-nonstandard-inputs"):
        raise RuntimeError("Unexpected default-policy result for bare legacy input")
    alternate_accepted = consensus_check(node, address, fixture["alternate_valid"])
    if alternate_accepted.get("accepted") is not True:
        raise RuntimeError("Alternate compact-pool subset failed Core consensus")
    node.rpc("invalidateblock", alternate_accepted["block_hash"])
    if node.rpc("getblockcount") != alternate_accepted["block_height"] - 1:
        raise RuntimeError("Invalidating alternate spend did not restore prevout")
    accepted = consensus_check(node, address, fixture["valid"])
    if accepted.get("accepted") is not True:
        raise RuntimeError("Real compact-pool round failed Core consensus")
    report.update({
        "fixture": fixture,
        "funding_transaction": funding,
        "funding_block_hash": funding_block,
        "wrong_key_order_consensus": failures["wrong_key_order"],
        "wrong_opening_consensus": failures["wrong_opening"],
        "wrong_subset_consensus": failures["wrong_subset"],
        "valid_policy": policy,
        "alternate_valid_consensus": alternate_accepted,
        "alternate_valid_invalidated_before_canonical": True,
        "valid_consensus": accepted,
    })


def report_passed(report):
    try:
        fixture = report["fixture"]
        valid = fixture["valid"]
        return (
            "infrastructure_error" not in report and
            report["schema_version"] == 1 and
            report["experiment"] == "funded-binohash-appendix-b-compact-pool" and
            report["bitcoin_core"]["commit"] == RELEASE["commit"] and
            report["initial_mocktime"] == START_TIME and
            fixture["compiler"]["commit"] == COMPILER_COMMIT and
            report["validated_instance"]["evidence_level"] == "differentially-validated" and
            report["validated_instance"]["deployment_class"] == "consensus-validated" and
            report["validated_instance"]["policy_result"] == "rejected: bare legacy input" and
            fixture["n"] == 120 and fixture["t"] == 8 and
            fixture["locking_script_bytes"] == 4017 and
            len(bytes.fromhex(fixture["locking_script_hex"])) == 4017 and
            fixture["conditional_core_opcode_charge"] == 140 and
            fixture["required_legacy_entry_items"] == 25 and
            fixture["required_auxiliary_hint_items"] == 16 and
            fixture["puzzle_signature_bytes"] == 71 and
            fixture["puzzle_nonce_trials"] == 2 and
            fixture["alternate_puzzle_nonce_trials"] == 1 and
            len(set(fixture["pool_signatures_hex"])) == 120 and
            len(set(fixture["pool_pubkeys_hex"])) == 120 and
            all(sig == f"30060201010201{i+1:02x}03"
                for i, sig in enumerate(fixture["pool_signatures_hex"])) and
            all(len(bytes.fromhex(key)) == 33 for key in fixture["pool_pubkeys_hex"]) and
            fixture["selected_puzzle_digest_hex"] != fixture["alternate_puzzle_digest_hex"] and
            fixture["puzzle_signature_hex"] != fixture["alternate_puzzle_signature_hex"] and
            report["funding_transaction"]["txid"] == fixture["funding_txid"] and
            report["valid_policy"]["allowed"] is False and
            report["valid_policy"]["reject-reason"] == "bad-txns-nonstandard-inputs" and
            report["valid_consensus"]["accepted"] is True and
            report["valid_consensus"]["block_height"] == 103 and
            report["alternate_valid_consensus"]["accepted"] is True and
            report["alternate_valid_consensus"]["block_height"] == 103 and
            report["alternate_valid_invalidated_before_canonical"] is True and
            fixture["alternate_valid"]["txid"] != valid["txid"] and
            rejection_matches(report["wrong_key_order_consensus"], fixture["wrong_key_order"]["txid"]) and
            rejection_matches(report["wrong_opening_consensus"], fixture["wrong_opening"]["txid"]) and
            rejection_matches(report["wrong_subset_consensus"], fixture["wrong_subset"]["txid"]) and
            valid["weight"] == 4 * valid["base_bytes"] and
            valid["weight"] == 2892 and
            valid["base_bytes"] == valid["total_bytes"] and
            valid["witness_items"] == 0 and
            valid["script_sig_bytes"] == [2, 584]
        )
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-core", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "target/core-regtest")
    parser.add_argument("--output", type=Path, default=ROOT / "target/binohash-appendix-b-compact-pool-v30.3.json")
    args = parser.parse_args()
    report = {
        "schema_version": 1,
        "experiment": "funded-binohash-appendix-b-compact-pool",
        "initial_mocktime": START_TIME,
        "scope": "One corrected n=120,t=8 bare legacy round with 120 distinct real nine-byte signatures and recovered keys; 71-byte test puzzle, not the 55-byte protocol puzzle. No pinning, second round, grinding work-factor or collision-security claim.",
        "validated_instance": {"evidence_level": "differentially-validated",
                               "deployment_class": "consensus-validated",
                               "policy_result": "rejected: bare legacy input"},
    }
    try:
        binary, provenance = core_binary(args.cache_dir.resolve(), args.download_core)
        report["bitcoin_core"] = provenance
        with tempfile.TemporaryDirectory(prefix="bitcoin-lab-binohash-compact-pool-") as directory:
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
