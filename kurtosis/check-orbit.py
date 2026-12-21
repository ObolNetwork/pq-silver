"""Check an orb-devnet-1 genesis and optionally compare running beacon nodes."""

import argparse
import json
from pathlib import Path
from urllib.request import urlopen

from eth_consensus_specs.gloas import mainnet as spec
from eth_consensus_specs.heze import mainnet as heze
from eth_consensus_specs.test.helpers.fulu.state import initialize_proposer_lookahead
from eth_consensus_specs.test.helpers.genesis import create_signed_genesis_block
from eth_consensus_specs.test.helpers.gloas.state import initialize_ptc_window
from ruamel.yaml import YAML


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def root(value):
    return "0x" + value.hash_tree_root().hex()


def check_balances(balances):
    # One high and two low chunks. Each participant can start at a different chunk.
    for start in range(0, len(balances), 75):
        high = 0
        for offset in range(start, start + 75, 25):
            chunk = balances[offset : offset + 25]
            if all(1000 * 10**9 <= balance <= 2000 * 10**9 for balance in chunk):
                high += 1
            else:
                require(
                    all(32 * 10**9 <= balance <= 100 * 10**9 for balance in chunk),
                    f"Unexpected balance range in chunk starting at validator {offset}",
                )
        require(high == 1, f"Expected one high-balance chunk starting in group {start}")


def check_genesis(network, heze_state=None):
    config = YAML(typ="safe").load(network / "config.yaml")
    for key, expected in {
        "PRESET_BASE": "mainnet",
        "FULU_FORK_EPOCH": 0,
        "GLOAS_FORK_EPOCH": 0,
        "HEZE_FORK_EPOCH": 1,
        "IZAR_FORK_EPOCH": 5,
        "ATTESTATION_SUBNET_COUNT_PQ": 1,
        "SUBNETS_PER_NODE_PQ": 1,
        "CORE_SIZE": 7168,
        "ORBIT_SIZE": 1024,
    }.items():
        require(str(config.get(key)) == str(expected), f"{key} must be {expected}")

    izar = config.get("IZAR_FORK_VERSION", 0)
    require(int(str(izar), 0) == 0x09000000, "Wrong Izar fork version")
    raw = (network / "genesis.ssz").read_bytes()
    state = spec.BeaconState.decode_bytes(raw)
    require(state.encode_bytes() == raw, "Noncanonical Gloas genesis")
    version = config["GLOAS_FORK_VERSION"]
    if isinstance(version, str):
        version = int(version, 16)
    require(state.slot == 0 and state.fork.epoch == 0, "Expected Gloas at genesis")
    require(state.fork.current_version == version.to_bytes(4, "big"), "Wrong Gloas fork version")
    require(len(state.validators) == len(state.balances) == 225, "Expected 225 validators")
    require(
        state.genesis_validators_root == state.validators.hash_tree_root(), "Wrong registry root"
    )
    check_balances(list(state.balances))
    pubkeys = set()
    for i, (v, balance) in enumerate(zip(state.validators, state.balances, strict=True)):
        require(
            v.effective_balance == balance // 10**9 * 10**9
            and v.withdrawal_credentials[0] == 2
            and not v.slashed
            and spec.is_active_validator(v, 0)
            and v.exit_epoch == spec.FAR_FUTURE_EPOCH
            and any(v.pubkey)
            and v.pubkey not in pubkeys
            and len(v.pubkey) == 48
            and v.withdrawal_credentials[12:]
            == bytes.fromhex("f39fd6e51aad88f6f4ce6ab8827279cfffb92266"),
            f"Unexpected validator {i} in genesis",
        )
        pubkeys.add(v.pubkey)

    require(
        state.proposer_lookahead == initialize_proposer_lookahead(spec, state),
        "Incorrect genesis proposer lookahead",
    )
    require(state.ptc_window == initialize_ptc_window(spec, state), "Incorrect genesis PTC window")
    block = create_signed_genesis_block(spec, state).message
    require(
        root(block.body) == "0x" + state.latest_block_header.body_root.hex(), "Wrong genesis body"
    )
    print("Genesis state", root(state))
    print("Genesis block", root(block))
    print("Proposer lookahead", root(state.proposer_lookahead))
    print("PTC window", root(state.ptc_window))
    if heze_state:
        check_registrations(heze_state, state.genesis_validators_root)
    return root(block)


def check_registrations(path, registry_root):
    state = heze.BeaconState.decode_bytes(path.read_bytes())
    require(state.genesis_validators_root == registry_root, "Heze state belongs to another genesis")
    require(32 <= state.slot < 160, "Expected a Heze state")
    records = {int(r.validator_index): r for r in state.validator_pq_registrations}
    require(set(records) == set(range(225)), "Incomplete Heze registrations")
    for index, record in records.items():
        require(32 <= record.slot < 96, f"Late or premature registration for {index}")
        if index == 224:
            require(
                record.target_index == 0
                and not any(record.pq_data)
                and record.sweep_threshold == 0,
                "Expected consolidation into validator 0",
            )
        else:
            require(
                record.target_index == index
                and any(record.pq_data)
                and record.sweep_threshold == 4096,
                f"Bad registration for {index}",
            )
    print("Last registration slot", max(r.slot for r in records.values()))


def beacon(url, endpoint):
    with urlopen(url.rstrip("/") + "/eth/v1/beacon/" + endpoint, timeout=10) as response:
        envelope = json.load(response)
    require(not envelope.get("execution_optimistic"), f"{url} is execution optimistic")
    return envelope["data"]


def compare_nodes(urls, genesis, minimum_epoch):
    for epoch in (3, 5, 6):
        if epoch > minimum_epoch:
            continue
        slot = epoch * int(spec.SLOTS_PER_EPOCH)
        roots = {beacon(url, f"states/{slot}/root")["root"] for url in urls}
        require(len(roots) == 1, f"Nodes disagree on state root at epoch {epoch}")
        print("Epoch", epoch, "state", roots.pop())
    observations = set()
    for url in urls:
        require(beacon(url, "headers/0")["root"] == genesis, f"{url} has a different genesis block")
        head = beacon(url, "headers/head")
        finalized = beacon(url, "states/head/finality_checkpoints")["finalized"]
        slot = int(head["header"]["message"]["slot"])
        epoch = int(finalized["epoch"])
        require(
            epoch >= minimum_epoch and int(finalized["root"], 16) != 0,
            f"{url} has not finalized epoch {minimum_epoch}",
        )
        print(url, "head", slot, head["root"], "finalized", epoch, finalized["root"])
        observations.add((slot, head["root"], epoch, finalized["root"]))
    require(len(observations) == 1, "Nodes disagree on head or finalized checkpoint")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("network", type=Path, help="directory with config.yaml and genesis.ssz")
    parser.add_argument("urls", nargs="*", help="beacon REST base URLs")
    parser.add_argument("--heze-state", type=Path, help="Heze SSZ state after registration")
    parser.add_argument("--minimum-epoch", type=int, default=1)
    args = parser.parse_args()
    if args.minimum_epoch < 1:
        parser.error("--minimum-epoch must be positive")
    if args.urls and len({url.rstrip("/") for url in args.urls}) < 2:
        parser.error("provide at least two distinct beacon URLs for comparison")
    genesis = check_genesis(args.network, args.heze_state)
    if args.urls:
        compare_nodes(args.urls, genesis, args.minimum_epoch)
