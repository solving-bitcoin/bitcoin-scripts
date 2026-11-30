#!/usr/bin/env python3
"""Validate composed four-mode pinning and two-round subsets under Core v30.3."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from binohash_core_regtest import consensus_probe
from core_regtest import RELEASE, ROOT, START_TIME, Node, core_binary, transaction
from tapscript_csv_regtest import generate as csv_generate

GENERATOR = "binohash_pinning_two_round_composition"
ZERO_TXID = "00" * 32
INPUT_VALUE = 1_000_000
FUNDING_FEE = 10_000


def generate(funding_txid, destination):
    raw = subprocess.check_output(
        ["cargo", "run", "--locked", "--quiet", "--example", GENERATOR,
         "--", funding_txid, destination], cwd=ROOT)
    return json.loads(raw)


def decoded_matches(node, tx):
    decoded = node.rpc("decoderawtransaction", tx["hex"])
    if (tx["base_bytes"] != tx["total_bytes"] or tx["weight"] != 4 * tx["base_bytes"] or
            decoded["txid"] != tx["txid"] or decoded["hash"] != tx["txid"] or
            decoded["weight"] != tx["weight"] or decoded["vsize"] != tx["vsize"] or
            decoded["size"] != tx["total_bytes"] or len(decoded["vin"]) != 2 or
            any("txinwitness" in item for item in decoded["vin"])):
        raise RuntimeError("Core decode disagrees with complete legacy transaction")
    return {"txid": decoded["txid"], "weight": decoded["weight"],
            "vsize": decoded["vsize"], "size": decoded["size"]}


def run(node, report):
    manifest, _ = csv_generate()
    if (manifest["expected_bitcoin_core_version"] != RELEASE["version"] or
            manifest["expected_bitcoin_core_commit"] != RELEASE["commit"]):
        raise RuntimeError("Pinned mining-address source changed Core version")
    address = manifest["mining_address"]
    destination = node.rpc("validateaddress", address)["scriptPubKey"]
    template = generate(ZERO_TXID, destination)
    if (template["experiment"] != "binohash-pinning-two-round-composition" or
            template["flags_hex"] != ["82", "02", "81", "01"] or
            template["selected_indices"][0] == template["selected_indices"][1] or
            len(template["pool_signatures_hex"]) != 4 or
            any(sig[-2:] != "03" for sig in template["pool_signatures_hex"])):
        raise RuntimeError("Composed template changed")
    hashes = node.rpc("generatetoaddress", 101, address)
    coinbase = node.rpc("getblock", hashes[0], 2)["tx"][0]
    coin = next(out for out in coinbase["vout"] if out["scriptPubKey"]["hex"] == destination)
    easy = bytes.fromhex(template["easy_script_pubkey_hex"])
    locking = bytes.fromhex(template["locking_script_hex"])
    for attempt in range(256):
        outputs = [(INPUT_VALUE, easy) for _ in range(64)]
        outputs += [(INPUT_VALUE, locking),
                    (5_000_000_000 - 65 * INPUT_VALUE - FUNDING_FEE - attempt,
                     bytes.fromhex(destination))]
        funding = transaction(coinbase["txid"], coin["n"], [b"\x51"], outputs)
        fixture = generate(funding["txid"], destination)
        if fixture["locking_script_hex"] == template["locking_script_hex"]:
            break
    else:
        raise RuntimeError("No bounded funding txid preserved the embedded-signature pool")
    funded = node.rpc("generateblock", address, [funding["hex"]])
    if funding["txid"] not in node.rpc("getblock", funded["hash"])["tx"]:
        raise RuntimeError("Bare locking output was not funded")
    report.update({"mining_address": address, "destination_script_pubkey_hex": destination,
                   "funding_search_attempt": attempt, "funding_transaction": funding,
                   "funding_block_hash": funded["hash"],
                   "fixture": fixture})
    report["rejections"] = {}
    for name in ("flip_first", "single_in_range"):
        tx = fixture["transactions"][name]
        report["rejections"][name] = {
            "decoded": decoded_matches(node, tx),
            "consensus": consensus_probe(node, address, tx, False),
        }
    for mutation in fixture["mutations"]:
        tx = mutation["transaction"]
        report["rejections"][mutation["name"]] = {
            "changed_modes": mutation["changed_modes"],
            "decoded": decoded_matches(node, tx),
            "consensus": consensus_probe(node, address, tx, False),
        }
    nonminimal = fixture["transactions"]["nonminimal_selector"]
    report["nonminimal_selector"] = {
        "decoded": decoded_matches(node, nonminimal),
        "policy": node.rpc("testmempoolaccept", [nonminimal["hex"]])[0],
        "consensus": consensus_probe(node, address, nonminimal, True),
    }
    node.rpc("invalidateblock", report["nonminimal_selector"]["consensus"]["block_hash"])
    valid = fixture["transactions"]["valid"]
    report["valid_decoded"] = decoded_matches(node, valid)
    report["valid_policy"] = node.rpc("testmempoolaccept", [valid["hex"]])[0]
    report["valid_consensus"] = consensus_probe(node, address, valid, True)


def report_passed(report):
    try:
        f = report["fixture"]
        valid = f["transactions"]["valid"]
        controls = {"flip_first", "single_in_range"}
        mutations = {"version", "selected_sequence", "locktime",
                     "other_prevout", "output_data", "other_sequence"}
        fixture_mutations = {m["name"]: m for m in f["mutations"]}
        rejections = report["rejections"]
        return (
            "infrastructure_error" not in report and report["schema_version"] == 1 and
            report["bitcoin_core"]["commit"] == RELEASE["commit"] and
            f["flags_hex"] == ["82", "02", "81", "01"] and
            f["selected_indices"][0] != f["selected_indices"][1] and
            len(f["pinning_signatures_hex"]) == 4 and
            all(len(bytes.fromhex(sig)) == 71 for sig in f["pinning_signatures_hex"]) and
            all(len(bytes.fromhex(sig)) == 71 for sig in f["selected_puzzle_signatures_hex"]) and
            len(f["pool_signatures_hex"]) == 4 and
            all(sig[-2:] == "03" for sig in f["pool_signatures_hex"]) and
            f["script_entry_data_items"] == 10 and
            f["hint_items"] == 0 and f["witness_items"] == 0 and
            f["fee_sat"] == 20_003 and
            report["valid_decoded"]["txid"] == valid["txid"] and
            report["valid_policy"].get("allowed") is False and
            report["valid_consensus"]["accepted"] is True and
            report["nonminimal_selector"]["decoded"]["txid"] != valid["txid"] and
            report["nonminimal_selector"]["policy"].get("allowed") is False and
            report["nonminimal_selector"]["consensus"]["accepted"] is True and
            len(f["mutations"]) == len(mutations) and
            set(fixture_mutations) == mutations and
            set(rejections) == controls | mutations and
            all(rejections[name]["decoded"]["txid"] == f["transactions"][name]["txid"]
                for name in controls) and
            all(rejections[name]["decoded"]["txid"] == fixture_mutations[name]["transaction"]["txid"] and
                rejections[name]["changed_modes"] == fixture_mutations[name]["changed_modes"]
                for name in mutations) and
            all(row["consensus"]["accepted"] is False for row in rejections.values())
        )
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-core", action="store_true")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "target/core-regtest")
    parser.add_argument("--output", type=Path, default=ROOT / "target/binohash-pinning-two-round-v30.3.json")
    args = parser.parse_args()
    report = {"schema_version": 1, "experiment": "funded-binohash-pinning-two-round-composition",
              "initial_mocktime": START_TIME,
              "scope": "One bounded bare-legacy spend: four low-work size-pinning checks then two one-of-two embedded-signature rounds; no full collision security or production work claim."}
    try:
        binary, provenance = core_binary(args.cache_dir.resolve(), args.download_core)
        report["bitcoin_core"] = provenance
        with tempfile.TemporaryDirectory(prefix="bitcoin-lab-binohash-composed-") as directory:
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
