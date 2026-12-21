"""Build an EF-format Orbit genesis and a block with a late core and orbit vote.

Run with the pinned executable spec, in a fresh process for each preset. All
seeds, balances and VRF branches here are public test data.
"""

import sys
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from eth_consensus_specs.test import context
from eth_consensus_specs.test.helpers import genesis, keys
from eth_consensus_specs.test.helpers.attestations import build_attestation_data
from eth_consensus_specs.test.helpers.block import build_empty_block
from eth_consensus_specs.test.utils.dumper import Dumper
from eth_consensus_specs.utils import xmss


def seed(index):
    return sha256(b"silver-orbit-test" + int(index).to_bytes(8, "little")).digest()


def validator(spec, index, balance):
    credentials = spec.COMPOUNDING_WITHDRAWAL_PREFIX + bytes(11) + seed(index)[12:]
    record = spec.get_validator_from_deposit(
        xmss.SkToPk(seed(index)), keys.get_vrf_root(index), credentials, balance
    )
    assert record.execution_address == seed(index)[12:]
    assert record.max_effective_balance == spec.MAX_EFFECTIVE_BALANCE_IZAR
    return record


def balance(index):
    low, high = (1000, 2000) if index // 25 % 3 == 0 else (32, 100)
    return (low + int.from_bytes(seed(index)[:8], "little") % (high - low + 1)) * 10**9


def make_genesis(spec):
    # The EF helper's fixed test key list runs out at 1024 validators.
    # Use short, real pruned keys for the larger fixture. This changes the keys
    # but leaves all consensus parameters, duty draws and verification intact.
    xmss.TEST_KEY_FIRST_LEAF = 0
    xmss.TEST_KEY_LEAVES = 4
    with patch.object(genesis, "build_mock_validator", validator):
        state = genesis.create_genesis_state(
            spec, [balance(i) for i in range(24000)], spec.MIN_ACTIVATION_BALANCE, builder_count=0
        )
    for epoch in (0, 1):
        members = spec.get_attesting_set(state, epoch)
        assert len(members.core) == 7168 and all(i // 25 % 3 == 0 for i in members.core)
        assert len(members.orbit) == 1024 and members.orbit_candidate_count == 16832
    assert state.attesting_sets[0].core == state.attesting_sets[1].core
    assert state.attesting_sets[0].orbit != state.attesting_sets[1].orbit
    return state


def mixed_block(spec, genesis_state):
    # Vote in slot 1, miss slot 2 and include in slot 3, across two committees.
    state = genesis_state.copy()
    spec.process_slots(state, spec.Slot(1))
    data = build_attestation_data(spec, state, state.slot, 0)
    singles = []
    members = spec.get_attesting_set(state, 0)
    for committee, pool in enumerate((members.core, members.orbit)):
        indices = spec.get_beacon_committee(state, state.slot, spec.CommitteeIndex(committee))
        index = next(i for i in indices if i in pool)
        singles.append(
            spec.SingleAttestation(
                data=data,
                committee_index=committee,
                attester_index=index,
                signature=spec.get_attestation_signature(state, data, seed(index), 0),
            )
        )
    block = build_empty_block(spec, state, spec.Slot(3))
    (attestation,) = spec.compute_block_attestations(state, singles, [])
    assert len(attestation.signature) == 2
    block.body.attestations.append(attestation)
    block.state_root = spec.compute_new_state_root(state, block)
    signed = spec.SignedBeaconBlock(
        message=block, signature=spec.get_block_signature(state, block, seed(block.proposer_index), 1)
    )
    post = genesis_state.copy()
    spec.state_transition(post, signed)
    assert all(post.current_epoch_participation[s.attester_index] for s in singles)
    return signed, post


def single_fork_fixture_config(config):
    # Pyspec composes Izar then PQ, while the devnet runs them as one fork.
    fixture = config.copy()
    fixture["IZAR_FORK_VERSION"] = fixture.pop("PQ_FORK_VERSION")
    fixture["IZAR_FORK_EPOCH"] = fixture.pop("PQ_FORK_EPOCH")
    return fixture


def generate(preset, output):
    if not __debug__ or not xmss.xmss_active:
        raise RuntimeError("Orbit fixtures require assertions and XMSS verification")
    spec, config = context.spec_with_config_overrides(
        context.spec_targets[preset]["pq"], context.fork_epochs_at_genesis("pq")
    )
    state = make_genesis(spec)
    signed, post = mixed_block(spec, state)
    out = output / preset / "pq" / "sanity" / "blocks" / "orb_devnet_0" / "late_mixed_vote"
    dumper = Dumper()
    for obj in (state.validators[0], state):
        case = output / preset / "pq" / "ssz_static" / type(obj).__name__ / "orbit" / "case_0"
        dumper.dump_ssz(case, "serialized", obj.encode_bytes())
        dumper.dump_data(case, "roots", {"root": "0x" + obj.hash_tree_root().hex()})
    for name, obj in (("pre", state), ("blocks_0", signed), ("post", post)):
        dumper.dump_ssz(out, name, obj.encode_bytes())
    dumper.dump_cfg(out, "config", single_fork_fixture_config(config))
    dumper.dump_meta(out, {"blocks_count": 1})
    roots = {
        "genesis": state.hash_tree_root(),
        "genesis_header": state.latest_block_header.hash_tree_root(),
        "proposer_lookahead": state.proposer_lookahead.hash_tree_root(),
        "ptc_window": state.ptc_window.hash_tree_root(),
        "block": signed.message.hash_tree_root(),
        "post": post.hash_tree_root(),
    }
    dumper.dump_data(out, "roots", {name: "0x" + root.hex() for name, root in roots.items()})
    # The bad vote changes the body and therefore also the header in the post-state.
    # Sign the root a verifier that skipped vote checks would compute. This rules out
    # false passes caused by a bad proposer signature or stale block/state roots.
    bad_vote = signed.copy()
    vote = bad_vote.message.body.attestations[0]
    vote.signature = spec.XMSSSignatures(data=list(reversed(vote.signature)))
    unchecked = post.copy()
    unchecked.latest_block_header.body_root = bad_vote.message.body.hash_tree_root()
    bad_vote.message.state_root = unchecked.hash_tree_root()
    bad_vote.signature = spec.get_block_signature(
        state, bad_vote.message, seed(bad_vote.message.proposer_index), 2
    )
    assert spec.verify_block_signature(state, bad_vote)
    bad_proposer = signed.copy()
    bad_proposer.signature = spec.XMSSSignature()
    for name, invalid in (("bad_proposer", bad_proposer), ("swapped_votes", bad_vote)):
        context.expect_assertion_error(lambda: spec.state_transition(state.copy(), invalid))
        dumper.dump_ssz(out, name, invalid.encode_bytes())
    print(
        f"{preset} Orbit genesis 0x{roots['genesis'].hex()} "
        f"and slot 3 block 0x{roots['block'].hex()}"
    )


if __name__ == "__main__":
    generate(sys.argv[1], Path(sys.argv[2]))
