"""Compare the Go generator's Izar genesis with consensus-specs v1.7.3."""

import argparse
from pathlib import Path

from eth_consensus_specs.test import context
from eth_consensus_specs.test.helpers.fulu.state import initialize_proposer_lookahead
from eth_consensus_specs.test.helpers.genesis import create_signed_genesis_block
from eth_consensus_specs.test.helpers.gloas.state import initialize_ptc_window
from frozendict import frozendict
from ruamel.yaml import YAML


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def configured_spec(config):
    base = context.spec_targets["mainnet"]["izar"]
    overrides = {}
    for key, value in config.items():
        if not hasattr(base.config, key):
            continue
        if key.endswith("_FORK_VERSION"):
            overrides[key] = int(str(value), 0).to_bytes(4, "big")
        elif key == "BLOB_SCHEDULE":
            overrides[key] = tuple(frozendict(entry) for entry in value or [])
        elif isinstance(value, int) and isinstance(getattr(base.config, key), int):
            overrides[key] = value
    return context.spec_with_config_overrides(base, overrides)[0]


def check(network, orbit):
    config = YAML(typ="safe").load(network / "config.yaml")
    spec = configured_spec(config)
    for key, expected in {
        "PRESET_BASE": "mainnet",
        "FULU_FORK_EPOCH": 0,
        "GLOAS_FORK_EPOCH": 0,
        "HEZE_FORK_EPOCH": 0,
        "IZAR_FORK_EPOCH": 0,
        "SHARD_COMMITTEE_PERIOD": 1,
        "CONSOLIDATION_CHURN_LIMIT_QUOTIENT": 1024,
        "CORE_SIZE": 112 if orbit else 7168,
        "ORBIT_SIZE": 16 if orbit else 1024,
    }.items():
        require(config.get(key) == expected, f"{key} must be {expected}")

    raw = (network / "genesis.ssz").read_bytes()
    state = spec.BeaconState.decode_bytes(raw)
    require(state.encode_bytes() == raw, "Noncanonical genesis SSZ")
    require(state.slot == 0 and state.fork.epoch == 0, "Expected genesis")
    require(
        state.fork.current_version
        == spec.config.IZAR_FORK_VERSION
        == bytes.fromhex("a0000038"),
        "Wrong Izar fork version",
    )
    require(
        state.fork.previous_version == spec.config.HEZE_FORK_VERSION,
        "Wrong previous fork",
    )
    require(
        state.genesis_validators_root == state.validators.hash_tree_root(),
        "Wrong registry root",
    )
    require(
        len(state.validators) == len(state.balances) == 256, "Expected 256 validators"
    )
    require(
        len({bytes(v.pubkey) for v in state.validators}) == 256,
        "Duplicate signing keys",
    )
    for i, (v, balance) in enumerate(
        zip(state.validators, state.balances, strict=True)
    ):
        lower, upper = (
            (8192, 8192) if i % 64 < 12 else (2048, 2048) if i % 64 < 24 else (32, 100)
        )
        require(
            lower * 10**9 <= balance <= upper * 10**9
            and balance == v.effective_balance
            and v.max_effective_balance == {12: 2048, 24: 100}.get(i, 8192) * 10**9
            and v.execution_address
            == bytes.fromhex("f39fd6e51aad88f6f4ce6ab8827279cfffb92266")
            and any(v.pubkey)
            and any(v.vrf_root)
            and not v.slashed
            and spec.is_active_validator(v, 0)
            and v.exit_epoch == spec.FAR_FUTURE_EPOCH,
            f"Unexpected validator {i}",
        )

    requests = spec.ExecutionRequests()
    require(len(spec.ExecutionRequests.model_fields) == 7, "Use consensus-specs v1.7.3")
    require(
        state.latest_execution_payload_bid.execution_requests_root
        == requests.hash_tree_root(),
        "Wrong empty execution requests root",
    )
    block = create_signed_genesis_block(spec, state).message
    require(
        state.latest_block_header.body_root == block.body.hash_tree_root(),
        "Wrong genesis body",
    )
    expected = spec.BeaconState.decode_bytes(raw)
    expected.attesting_sets = spec.AttestingSets()
    spec.initialize_attesting_sets(expected)
    require(
        expected.attesting_sets == state.attesting_sets, "Wrong genesis attesting sets"
    )
    require(
        state.proposer_lookahead == initialize_proposer_lookahead(spec, state),
        "Wrong proposers",
    )
    require(
        state.ptc_window == initialize_ptc_window(spec, state),
        "Wrong payload committees",
    )
    for group in state.attesting_sets[:2]:
        print(
            "Epoch",
            group.epoch,
            "core",
            len(group.core),
            "orbit",
            len(group.orbit),
            "candidates",
            group.orbit_candidate_count,
        )
    go_root = (network / "genesis.ssz.root").read_text().strip()
    py_root = state.hash_tree_root().hex()
    print(
        "Fork digest",
        spec.compute_fork_digest(state.genesis_validators_root, spec.Epoch(0)).hex(),
    )
    print("Empty requests", requests.hash_tree_root().hex())
    print("Genesis block", block.hash_tree_root().hex())
    print("Go genesis", go_root)
    print("Python genesis", py_root)
    require(go_root == py_root, "Genesis state roots differ")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("network", type=Path)
    parser.add_argument("--orbit", action="store_true")
    args = parser.parse_args()
    check(args.network, args.orbit)
