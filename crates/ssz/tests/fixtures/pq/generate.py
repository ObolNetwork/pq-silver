"""Run with the built consensus-specs pq-orbit (9954c20c) Python environment."""

from pathlib import Path
from random import Random

from eth_consensus_specs.pq import mainnet, minimal


def vectors():
    # These test SSZ layout and hashing. The signature bytes are arbitrary.
    randbytes = Random(8558).randbytes
    yield mainnet.ExecutionRequests()
    yield mainnet.BeaconBlockBody()
    yield mainnet.ProposerSlashing.decode_bytes(randbytes(2 * (112 + 2264)))
    yield mainnet.SignedExecutionPayloadBid(
        message=mainnet.ExecutionPayloadBid(
            slot=mainnet.Slot(21),
            blob_kzg_commitments=mainnet.BlobKZGCommitments.decode_bytes(randbytes(3 * 48)),
        ),
        signature=mainnet.XMSSSignature(randbytes(2264)),
    )
    yield mainnet.ExecutionRequests(
        validator_preregistrations=mainnet.ValidatorPreregistrationRequests.decode_bytes(randbytes(112)),
        builder_preregistrations=mainnet.BuilderPreregistrationRequests.decode_bytes(randbytes(72)),
        voluntary_exits=mainnet.VoluntaryExitRequests.decode_bytes(randbytes(40)),
    )

    for p in (mainnet, minimal):
        vote = p.Attestation(
            aggregation_bits=p.AggregationBits.decode_bytes(b"\x81\x01"),
            data=p.AttestationData.decode_bytes(randbytes(128)),
            signature=p.XMSSSignatures.decode_bytes(randbytes(2 * 2264)),
            committee_bits=p.CommitteeBits(data=[i in (0, 2) for i in range(p.MAX_COMMITTEES_PER_SLOT)]),
        )
        first = p.IndexedAttestation(
            attesting_indices=p.AttestingIndices(data=[p.ValidatorIndex(2), p.ValidatorIndex(513)]),
            data=vote.data,
            signature=vote.signature,
        )
        second = p.IndexedAttestation(
            attesting_indices=p.AttestingIndices(data=[p.ValidatorIndex(2)]),
            data=p.AttestationData.decode_bytes(randbytes(128)),
            signature=p.XMSSSignatures.decode_bytes(randbytes(2264)),
        )
        yield p.BeaconBlockBody(
            randao_reveal=p.VRFProof.decode_bytes(randbytes(1320)),
            attester_slashings=p.AttesterSlashings(
                data=[p.AttesterSlashing(attestation_1=first, attestation_2=second)]
            ),
            attestations=p.Attestations(data=[vote]),
        )

    sweep = mainnet.SetSweepThresholdRequest.decode_bytes(randbytes(68))
    yield sweep
    yield mainnet.ExecutionRequests(sweep_thresholds=mainnet.SweepThresholdRequests(data=[sweep]))
    yield mainnet.ExecutionRequests(
        validator_pq_registrations=mainnet.ValidatorPQRegistrationRequests.decode_bytes(randbytes(2 * 150)),
        builder_pq_registrations=mainnet.BuilderPQRegistrationRequests.decode_bytes(randbytes(2 * 108)),
    )


with Path(__file__).with_name("reference_vectors.txt").open("w") as out:
    for obj in vectors():
        name = type(obj).__name__
        if name == "BeaconBlockBody" and obj.attestations:
            name += "_" + type(obj).__module__.split(".")[-1]
        print(name, obj.encode_bytes().hex(), obj.hash_tree_root().hex(), file=out)
        if name == "ExecutionRequests" and obj.validator_pq_registrations:
            root = mainnet.compute_pre_fork_execution_requests_root(obj)
            print("PreForkExecutionRequests", obj.encode_bytes().hex(), root.hex(), file=out)
