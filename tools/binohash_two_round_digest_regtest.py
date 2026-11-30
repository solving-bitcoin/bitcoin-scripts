#!/usr/bin/env python3
"""Validate a Script-readable value from two reduced legacy Binohash rounds."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from binohash_core_regtest import consensus_probe, decoded_matches
from core_regtest import RELEASE, ROOT, START_TIME, Node, core_binary, transaction
from tapscript_csv_regtest import generate as csv_generate

GENERATOR = "binohash_two_round_digest"
ZERO_TXID = "00" * 32
INPUT_VALUE = 1_000_000
FUNDING_FEE = 10_000
CONTROLS = (
    "flip_first", "flip_second", "reordered", "wrong_size",
    "wrong_claim", "nonminimal_claim", "nonminimal_first",
    "negative_zero_second",
)
REJECTIONS = {
    "flip_first": "Script failed an OP_CHECKMULTISIGVERIFY operation",
    "flip_second": "Script failed an OP_CHECKMULTISIGVERIFY operation",
    "reordered": "Script failed an OP_CHECKMULTISIGVERIFY operation",
    "wrong_size": "Script failed an OP_EQUALVERIFY operation",
    "wrong_claim": "Script evaluated without error but finished with a false/empty top stack element",
    "nonminimal_claim": "Script evaluated without error but finished with a false/empty top stack element",
    "nonminimal_first": "Script failed an OP_VERIFY operation",
    "negative_zero_second": "Script failed an OP_VERIFY operation",
}


def generate(funding_txid, destination):
    raw = subprocess.check_output(
        ["cargo", "run", "--locked", "--quiet", "--example", GENERATOR,
         "--", funding_txid, destination], cwd=ROOT)
    return json.loads(raw)


def run(node, report):
    manifest, _ = csv_generate()
    if (manifest["expected_bitcoin_core_version"] != RELEASE["version"] or
            manifest["expected_bitcoin_core_commit"] != RELEASE["commit"]):
        raise RuntimeError("Pinned mining-address source changed Core version")
    address = manifest["mining_address"]
    destination = node.rpc("validateaddress", address)["scriptPubKey"]
    if destination != manifest["destination_script_pubkey_hex"]:
        raise RuntimeError("Core and mining-address generator disagree")
    report["mining_address"] = address
    report["destination_script_pubkey_hex"] = destination
    template = generate(ZERO_TXID, destination)
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=ROOT))
    packages = [package for package in metadata["packages"]
                if package["name"] == "bitcoin-script"]
    if (len(packages) != 1 or any(template["compiler"][key] != packages[0][key]
                                  for key in ("name", "version", "source"))):
        raise RuntimeError("Compiled script compiler differs from Cargo's resolved graph")
    if (template["experiment"] != "binohash-two-round-digest-export" or
            template["funding_txid"] != ZERO_TXID or
            template["target_puzzle_signature_bytes"] != 71 or
            template["selected_indices"] != [0, 1] or
            template["exported_selector_items_hex"] != ["01", ""] or
            template["exported_pair_numeric"] != 2 or
            template["claim_item_hex"] != "02" or
            template["script_entry_data_items"] != 7 or
            template["redeem_static_non_push_opcodes"] != 43 or
            template["core_opcode_charge_if_both_multisig_execute"] != 47 or
            template["redeem_script_bytes"] > 520):
        raise RuntimeError("Two-round digest template changed")
    hashes = node.rpc("generatetoaddress", 101, address)
    coinbase = node.rpc("getblock", hashes[0], 2)["tx"][0]
    coin = next(output for output in coinbase["vout"]
                if output["scriptPubKey"]["hex"] == destination)
    easy = bytes.fromhex(template["easy_script_pubkey_hex"])
    locking = bytes.fromhex(template["locking_script_hex"])
    for attempt in range(128):
        outputs = [(INPUT_VALUE, easy), (INPUT_VALUE, locking),
                   (5_000_000_000 - 2 * INPUT_VALUE - FUNDING_FEE - attempt,
                    bytes.fromhex(destination))]
        funding = transaction(coinbase["txid"], coin["n"], [b"\x51"], outputs)
        fixture = generate(funding["txid"], destination)
        if (fixture["locking_script_hex"] == template["locking_script_hex"] and
                fixture["selected_pool_variant"] == template["selected_pool_variant"]):
            break
    else:
        raise RuntimeError("No deterministic funding txid preserved the two-round script")
    if fixture["compiler"] != template["compiler"]:
        raise RuntimeError("Compiler identity changed during funding search")
    report["funding_search_attempt"] = attempt
    report["funding_transaction"] = funding
    if node.rpc("sendrawtransaction", funding["hex"]) != funding["txid"]:
        raise RuntimeError("Funding transaction identity changed")
    block = node.rpc("generatetoaddress", 1, address)[0]
    if funding["txid"] not in node.rpc("getblock", block)["tx"]:
        raise RuntimeError("Funding transaction was not confirmed")
    report["funding_block_hash"] = block
    report["fixture"] = fixture
    report["controls"] = {}
    for name in CONTROLS:
        tx = fixture["transactions"][name]
        decoded = decoded_matches(node, tx)
        consensus = consensus_probe(node, address, tx, False)
        expected = REJECTIONS[name]
        prefix = ("TestBlockValidity failed: block-script-verify-flag-failed "
                  f"({expected}), input 1 of {tx['txid']}")
        if consensus.get("rpc_code") != -25 or not consensus.get("reason", "").startswith(prefix):
            raise RuntimeError(f"Unexpected Core rejection for {name}: {consensus}")
        report["controls"][name] = {"decoded": decoded, "consensus": consensus}
    valid = fixture["transactions"]["valid"]
    report["valid_decoded"] = decoded_matches(node, valid)
    report["valid_policy"] = node.rpc("testmempoolaccept", [valid["hex"]])[0]
    report["valid_consensus"] = consensus_probe(node, address, valid, True)


def report_passed(report):
    try:
        fixture = report["fixture"]
        compiler = fixture["compiler"]
        commit = compiler["commit"]
        valid = fixture["transactions"]["valid"]
        if ("infrastructure_error" in report or report["schema_version"] != 1 or
                report["experiment"] != "funded-binohash-two-round-digest-export" or
                report["bitcoin_core"]["commit"] != RELEASE["commit"] or
                compiler["name"] != "bitcoin-script" or
                compiler["policy"] != "ScriptCompilation::compile_with_policy" or
                not isinstance(commit, str) or len(commit) != 40 or
                any(c not in "0123456789abcdef" for c in commit) or
                compiler["source"].rpartition("#")[2] != commit or
                fixture["funding_txid"] != report["funding_transaction"]["txid"] or
                report["funding_search_attempt"] != 29 or
                fixture["selected_pool_variant"] != 0 or
                fixture["pool_variant_attempts"] != 1 or
                fixture["selected_indices"] != [0, 1] or
                fixture["round_candidate_counts"] != [1, 2] or
                fixture["exported_selector_items_hex"] != ["01", ""] or
                fixture["exported_pair_numeric"] != 2 or
                fixture["pair_commitment_hex"] != "a6bb94c8792c395785787280dc188d114e1f339b" or
                fixture["claim_item_hex"] != "02" or
                fixture["script_entry_data_items"] != 7 or
                fixture["target_puzzle_signature_bytes"] != 71 or
                fixture["redeem_static_non_push_opcodes"] != 43 or
                fixture["core_opcode_charge_if_both_multisig_execute"] != 47 or
                fixture["redeem_script_bytes"] != len(bytes.fromhex(fixture["redeem_script_hex"])) or
                fixture["redeem_script_bytes"] > 520 or
                fixture["redeem_script_bytes"] != 503 or
                fixture["locking_script_bytes"] != 23 or
                fixture["hint_items"] != 0 or fixture["witness_items"] != 0 or
                len(fixture["pool_signatures_hex"]) != 4 or
                len(fixture["selected_puzzle_signatures_hex"]) != 2 or
                any(len(bytes.fromhex(sig)) != 71 for sig in
                    fixture["selected_puzzle_signatures_hex"]) or
                set(fixture["transactions"]) != set(CONTROLS) | {"valid"} or
                set(report["controls"]) != set(CONTROLS) or
                valid["weight"] != 4 * valid["base_bytes"] or
                valid["weight"] != 3176 or
                len(valid["input_script_sig_bytes"]) != 2 or
                valid["input_script_sig_bytes"][1] > 1650 or
                valid["input_script_sig_bytes"] != [2, 655] or
                report["valid_decoded"]["txid"] != valid["txid"] or
                report["valid_decoded"]["weight"] != valid["weight"] or
                report["valid_policy"]["allowed"] is not False or
                report["valid_policy"]["reject-reason"] !=
                "mempool-script-verify-flag-failed (Signature is found in scriptCode)" or
                report["valid_consensus"]["accepted"] is not True or
                report["valid_consensus"]["block_height"] != 103):
            return False
        for round_index, choice in enumerate(fixture["selected_indices"]):
            candidates = fixture["round_candidates"][round_index]
            if (len(candidates) != fixture["round_candidate_counts"][round_index] or
                    candidates[-1]["choice"] != choice or
                    candidates[-1]["passes_size"] is not True or
                    candidates[-1]["digest_hex"] != fixture["selected_digests_hex"][round_index]):
                return False
        for name in CONTROLS:
            tx = fixture["transactions"][name]
            row = report["controls"][name]
            prefix = ("TestBlockValidity failed: block-script-verify-flag-failed "
                      f"({REJECTIONS[name]}), input 1 of {tx['txid']}")
            if (tx["txid"] == valid["txid"] or
                    row["decoded"]["txid"] != tx["txid"] or
                    row["consensus"]["accepted"] is not False or
                    row["consensus"]["rpc_code"] != -25 or
                    not row["consensus"]["reason"].startswith(prefix)):
                return False
        return True
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-core", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "target/core-regtest")
    parser.add_argument("--output", type=Path, default=ROOT / "target/binohash-two-round-digest-v30.3.json")
    args = parser.parse_args()
    report = {"schema_version": 1, "experiment": "funded-binohash-two-round-digest-export",
              "initial_mocktime": START_TIME,
              "scope": "Two reduced one-of-two FindAndDelete signature pools export their original raw selectors through signature checks into an ordered committed Script predicate; no full Binohash security, pinning, or security-scale work claim."}
    try:
        binary, provenance = core_binary(args.cache_dir.resolve(), args.download_core)
        report["bitcoin_core"] = provenance
        with tempfile.TemporaryDirectory(prefix="bitcoin-lab-binohash-two-round-digest-") as directory:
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
