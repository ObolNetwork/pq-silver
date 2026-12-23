#![cfg(feature = "ef_tests")]

use std::fs;

mod ef_common;

use ef_common::{preset_tests_dir, snappy_decode};
use serde::Deserialize;
use silver_beacon_state::ssz_hash;
use silver_beacon_state_data::{
    BeaconState, BuilderPqRegistration, FinalizedValidators, HashFormat, PqRegistration,
    SpecConfig, ValidatorPqRegistration, ValidatorsGroup, hash_tree_root_block_header,
    pq_builder_keys, pq_validator_keys,
};
use silver_common::{
    merkle::FixedContainer,
    ssz_hash::{HashedBody, hash_tree_root_body},
    ssz_hash_gloas::ExecutionRequestsView,
    ssz_hash_pq::ExecutionRequestsPqView,
    ssz_view::{
        AttestationPqView, AttestationView, AttesterSlashingPqView, AttesterSlashingView,
        BEACON_BLOCK_BODY_FIXED, BeaconBlockBodyFuluView, BeaconBlockBodyGloasView,
        BeaconBlockBodyPqView, BuilderPqRegistrationRequestView, ExecutionPayloadBidView,
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, IndexedAttestationPqView,
        IndexedAttestationView, PayloadAttestationView, ProposerPreferencesView,
        ProposerSlashingPqView, SignedExecutionPayloadBidPqView, SignedExecutionPayloadBidView,
        SignedExecutionPayloadEnvelopePqView, SignedExecutionPayloadEnvelopeView,
        SignedProposerPreferencesView, ValidatorPqRegistrationRequestView,
    },
};
use silver_ssz::{
    block_body::{BeaconBlockBodyFulu, BeaconBlockBodyGloas},
    body_offsets::{BodyFork, BodyOffsets},
};

fn run_ssz_static(fork: &str, type_name: &str, hash_fn: impl Fn(&[u8]) -> [u8; 32]) {
    let base = preset_tests_dir().join(fork).join("ssz_static").join(type_name);
    let mut pass = 0;
    let mut fail = 0;
    for (name, dir) in ef_common::iter_test_cases(&base) {
        let ssz = snappy_decode(&dir.join("serialized.ssz_snappy"));
        let roots_path = dir.join("roots.yaml");
        if name.starts_with("ssz_limit/") {
            let meta: serde_yml::Value =
                serde_yml::from_slice(&fs::read(dir.join("meta.yaml")).unwrap()).unwrap();
            let valid = meta["valid"].as_bool().unwrap();
            assert_eq!(roots_path.is_file(), valid, "{fork}/{type_name}/{name}");
            if fork == "izar" {
                let accepted = match type_name {
                    "Attestation" => AttestationPqView::check_canonical(&ssz),
                    "IndexedAttestation" => IndexedAttestationPqView::check_canonical(&ssz),
                    "BeaconBlockBody" => {
                        BeaconBlockBodyPqView::check_canonical(&ssz) &&
                            BeaconBlockBodyPqView::check_operation_limits(&ssz).is_ok()
                    }
                    "ExecutionRequests" => {
                        ExecutionRequestsPqView::check_canonical(&ssz) &&
                            ExecutionRequestsPqView::check_counts(&ssz).is_ok()
                    }
                    _ => panic!("missing Izar limit check for {type_name}"),
                };
                assert_eq!(accepted, valid, "{fork}/{type_name}/{name}");
            }
            if !valid {
                continue;
            }
        }

        let our_root = hash_fn(&ssz);
        let expected = parse_root(&fs::read_to_string(&roots_path).unwrap());
        if our_root == expected {
            pass += 1;
        } else {
            fail += 1;
            eprintln!(
                "{fork}/{type_name}/{name}: got {} expected {}",
                hex(&our_root),
                hex(&expected)
            );
        }
    }
    eprintln!("{fork}/{type_name}: {pass} passed, {fail} failed");
    assert_eq!(fail, 0, "{fork}/{type_name}: {fail} test(s) failed");
    assert!(pass > 0, "{fork}/{type_name}: vector dir exists but no cases ran");
}

fn parse_root(yaml: &str) -> [u8; 32] {
    for line in yaml.lines() {
        if let Some(val) = line.strip_prefix("root:") {
            let hex_str = val.trim().trim_matches('\'').strip_prefix("0x").unwrap_or("");
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).unwrap();
            }
            return out;
        }
    }
    [0u8; 32]
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn fulu_beacon_block_body() {
    run_ssz_static("fulu", "BeaconBlockBody", move |ssz| ssz_hash::hash_tree_root_body_fulu(ssz));
}

/// Rebuilt from its fields, every body is byte-identical and keeps its root.
#[test]
fn fulu_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("fulu", "BeaconBlockBody", |ssz| {
        let encoded = encoded(&reencode_fulu_body(ssz));
        assert_eq!(encoded, ssz);
        ssz_hash::hash_tree_root_body_fulu(&encoded)
    });
}

/// Hashed from its fixed part and its fields, apart, every body keeps its root.
#[test]
fn fulu_beacon_block_body_hashes_from_its_parts() {
    run_ssz_static("fulu", "BeaconBlockBody", |ssz| {
        let body = reencode_fulu_body(ssz);
        let mut fixed = [0; BEACON_BLOCK_BODY_FIXED];
        let parts = body.write_fixed(&mut fixed).unwrap();
        ssz_hash::hash_tree_root_body_fulu_with_roots(&parts).0
    });
}

/// Rebuilt from its fields, every body is byte-identical and keeps its root.
#[test]
fn gloas_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("gloas", "BeaconBlockBody", |ssz| {
        let body = reencode_gloas_body(ssz);
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        assert_eq!(encoded, ssz);
        hash_tree_root_body(&encoded, BodyFork::Gloas)
    });
}

/// Encoded, parsed and hashed as block production does, every body keeps its
/// root.
#[test]
fn gloas_beacon_block_body_hashes_as_production_does() {
    run_ssz_static("gloas", "BeaconBlockBody", |ssz| {
        let body = reencode_gloas_body(ssz);
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        let offsets = BodyOffsets::validated(&encoded, BodyFork::Gloas).unwrap();
        HashedBody::of(&offsets).root
    });
}

/// The Gloas fixed part keeps Fulu's offset positions.
fn reencode_gloas_body(ssz: &[u8]) -> BeaconBlockBodyGloas<'_> {
    let starts = BeaconBlockBodyFuluView::VARIABLE_OFFSETS
        .map(|at| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap()) as usize);
    let field = |i: usize| &ssz[starts[i]..starts.get(i + 1).copied().unwrap_or(ssz.len())];
    BeaconBlockBodyGloas {
        randao_reveal: BeaconBlockBodyGloasView::randao_reveal(ssz),
        eth1_data: Some(BeaconBlockBodyGloasView::eth1_data(ssz)),
        graffiti: BeaconBlockBodyGloasView::graffiti(ssz),
        proposer_slashings: field(0),
        attester_slashings: field(1),
        attestations: field(2),
        deposits: field(3),
        voluntary_exits: field(4),
        sync_aggregate: BeaconBlockBodyGloasView::sync_aggregate(ssz),
        bls_to_execution_changes: field(5),
        signed_execution_payload_bid: field(6),
        payload_attestations: field(7),
        parent_execution_requests: field(8),
    }
}

fn reencode_fulu_body(ssz: &[u8]) -> BeaconBlockBodyFulu<'_> {
    let starts = BeaconBlockBodyFuluView::VARIABLE_OFFSETS
        .map(|at| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap()) as usize);
    let field = |i: usize| &ssz[starts[i]..starts.get(i + 1).copied().unwrap_or(ssz.len())];
    BeaconBlockBodyFulu {
        randao_reveal: BeaconBlockBodyFuluView::randao_reveal(ssz),
        eth1_data: BeaconBlockBodyFuluView::eth1_data(ssz),
        graffiti: BeaconBlockBodyFuluView::graffiti(ssz),
        proposer_slashings: field(0),
        attester_slashings: field(1),
        attestations: field(2),
        deposits: field(3),
        voluntary_exits: field(4),
        sync_aggregate: BeaconBlockBodyFuluView::sync_aggregate(ssz),
        execution_payload: field(5),
        bls_to_execution_changes: field(6),
        blob_kzg_commitments: field(7),
        execution_requests: field(8),
    }
}

fn encoded(body: &BeaconBlockBodyFulu<'_>) -> Vec<u8> {
    let mut out = vec![0; body.ssz_len()];
    body.encode(&mut out);
    out
}

#[test]
fn fulu_attestation() {
    run_ssz_static("fulu", "Attestation", move |ssz| ssz_hash::hash_attestation(ssz));
}

#[test]
fn fulu_indexed_attestation() {
    run_ssz_static("fulu", "IndexedAttestation", move |ssz| {
        ssz_hash::hash_indexed_attestation(ssz)
    });
}

#[test]
fn fulu_attester_slashing() {
    run_ssz_static("fulu", "AttesterSlashing", move |ssz| ssz_hash::hash_attester_slashing(ssz));
}

#[test]
fn gloas_beacon_block_body() {
    run_ssz_static("gloas", "BeaconBlockBody", move |ssz| {
        hash_tree_root_body(ssz, BodyFork::Gloas)
    });
}

#[test]
fn heze_beacon_block_body() {
    run_ssz_static("heze", "BeaconBlockBody", move |ssz| hash_tree_root_body(ssz, BodyFork::Heze));
}

#[test]
fn gloas_attestation() {
    attestation("gloas");
}

#[test]
fn heze_attestation() {
    attestation("heze");
}

fn attestation(fork: &str) {
    run_ssz_static(fork, "Attestation", move |ssz| AttestationView::hash_tree_root_gloas(ssz));
}

#[test]
fn gloas_indexed_attestation() {
    indexed_attestation("gloas");
}

#[test]
fn heze_indexed_attestation() {
    indexed_attestation("heze");
}

fn indexed_attestation(fork: &str) {
    run_ssz_static(fork, "IndexedAttestation", move |ssz| {
        IndexedAttestationView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_attester_slashing() {
    attester_slashing("gloas");
}

#[test]
fn heze_attester_slashing() {
    attester_slashing("heze");
}

fn attester_slashing(fork: &str) {
    run_ssz_static(fork, "AttesterSlashing", move |ssz| {
        AttesterSlashingView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_execution_payload_bid() {
    execution_payload_bid("gloas");
}

#[test]
fn heze_execution_payload_bid() {
    execution_payload_bid("heze");
}

fn execution_payload_bid(fork: &str) {
    run_ssz_static(fork, "ExecutionPayloadBid", move |ssz| {
        ExecutionPayloadBidView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_proposer_preferences() {
    proposer_preferences("gloas");
}

#[test]
fn heze_proposer_preferences() {
    proposer_preferences("heze");
}

fn proposer_preferences(fork: &str) {
    run_ssz_static(fork, "ProposerPreferences", move |ssz| {
        ProposerPreferencesView::hash_tree_root(ssz.try_into().unwrap())
    });
}

#[test]
fn gloas_signed_proposer_preferences() {
    signed_proposer_preferences("gloas");
}

#[test]
fn heze_signed_proposer_preferences() {
    signed_proposer_preferences("heze");
}

fn signed_proposer_preferences(fork: &str) {
    run_ssz_static(fork, "SignedProposerPreferences", move |ssz| {
        SignedProposerPreferencesView::hash_tree_root(ssz.try_into().unwrap())
    });
}

#[test]
fn gloas_signed_execution_payload_bid() {
    signed_execution_payload_bid("gloas");
}

#[test]
fn heze_signed_execution_payload_bid() {
    signed_execution_payload_bid("heze");
}

fn signed_execution_payload_bid(fork: &str) {
    run_ssz_static(fork, "SignedExecutionPayloadBid", move |ssz| {
        SignedExecutionPayloadBidView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_execution_payload() {
    execution_payload("gloas");
}

#[test]
fn heze_execution_payload() {
    execution_payload("heze");
}

fn execution_payload(fork: &str) {
    run_ssz_static(fork, "ExecutionPayload", move |ssz| {
        ExecutionPayloadView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_execution_payload_envelope() {
    execution_payload_envelope("gloas");
}

#[test]
fn heze_execution_payload_envelope() {
    execution_payload_envelope("heze");
}

fn execution_payload_envelope(fork: &str) {
    run_ssz_static(fork, "ExecutionPayloadEnvelope", move |ssz| {
        ExecutionPayloadEnvelopeView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_signed_execution_payload_envelope() {
    signed_execution_payload_envelope("gloas");
}

#[test]
fn heze_signed_execution_payload_envelope() {
    signed_execution_payload_envelope("heze");
}

fn signed_execution_payload_envelope(fork: &str) {
    run_ssz_static(fork, "SignedExecutionPayloadEnvelope", move |ssz| {
        SignedExecutionPayloadEnvelopeView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_payload_attestation() {
    payload_attestation("gloas");
}

#[test]
fn heze_payload_attestation() {
    payload_attestation("heze");
}

fn payload_attestation(fork: &str) {
    run_ssz_static(fork, "PayloadAttestation", move |ssz| {
        PayloadAttestationView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_execution_requests() {
    execution_requests("gloas");
}

#[test]
fn heze_execution_requests() {
    execution_requests("heze");
}

fn execution_requests(fork: &str) {
    run_ssz_static(fork, "ExecutionRequests", move |ssz| {
        ExecutionRequestsView::hash_tree_root(ssz)
    });
}

#[test]
fn fulu_beacon_block_header() {
    run_ssz_static("fulu", "BeaconBlockHeader", move |ssz| {
        let h = silver_beacon_state_data::BeaconBlockHeader {
            slot: u64::from_le_bytes(ssz[0..8].try_into().unwrap()),
            proposer_index: u64::from_le_bytes(ssz[8..16].try_into().unwrap()),
            parent_root: ssz[16..48].try_into().unwrap(),
            state_root: ssz[48..80].try_into().unwrap(),
            body_root: ssz[80..112].try_into().unwrap(),
        };
        hash_tree_root_block_header(&h)
    });
}

/// Rebuilt from its fields by the production encoder, every body is
/// byte-identical.
#[test]
fn heze_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("heze", "BeaconBlockBody", |ssz| {
        let offsets = BodyOffsets::new(ssz, BodyFork::Heze).unwrap();
        let body = BeaconBlockBodyGloas {
            randao_reveal: offsets.randao_reveal(),
            eth1_data: None,
            graffiti: offsets.graffiti(),
            proposer_slashings: offsets.proposer_slashings().unwrap(),
            attester_slashings: offsets.attester_slashings().unwrap(),
            attestations: offsets.attestations().unwrap(),
            deposits: &[],
            voluntary_exits: offsets.voluntary_exits().unwrap(),
            sync_aggregate: offsets.sync_aggregate().unwrap(),
            bls_to_execution_changes: offsets.bls_changes().unwrap(),
            signed_execution_payload_bid: offsets.signed_bid().unwrap(),
            payload_attestations: offsets.payload_attestations().unwrap(),
            parent_execution_requests: offsets.parent_execution_requests(),
        };
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        assert_eq!(encoded, ssz);
        HashedBody::of(&offsets).root
    });
}

#[test]
fn heze_validator_pq_registration_request() {
    run_ssz_static("heze", "ValidatorPQRegistrationRequest", |ssz| {
        ValidatorPqRegistrationRequestView::hash_tree_root(ssz)
    });
}

#[test]
fn heze_builder_pq_registration_request() {
    run_ssz_static("heze", "BuilderPQRegistrationRequest", |ssz| {
        BuilderPqRegistrationRequestView::hash_tree_root(ssz)
    });
}

#[test]
fn heze_validator_pq_registration() {
    run_ssz_static("heze", "ValidatorPQRegistration", |ssz| {
        ValidatorPqRegistration::read_ssz(ssz).leaf()
    });
}

#[test]
fn heze_builder_pq_registration() {
    run_ssz_static("heze", "BuilderPQRegistration", |ssz| {
        BuilderPqRegistration::read_ssz(ssz).leaf()
    });
}

#[test]
fn izar_validator() {
    run_ssz_static("izar", "Validator", |ssz| {
        let validators = FinalizedValidators::try_new_xmss(ssz).unwrap();
        assert_eq!(validators.validator_count(), 1);
        let mut group = ValidatorsGroup::new(validators, HashFormat::Progressive);
        group.roll_fresh().hashed_readers().1.get(0)
    });
}

#[test]
fn izar_beacon_state() {
    #[derive(Deserialize)]
    struct State {
        validators: Vec<Validator>,
        builders: Vec<Builder>,
    }
    #[derive(Deserialize)]
    struct Validator {
        pubkey: String,
        vrf_root: String,
    }
    #[derive(Deserialize)]
    struct Builder {
        pubkey: String,
    }
    let base = preset_tests_dir().join("izar/ssz_static/BeaconState");
    for (name, dir) in ef_common::iter_test_cases(&base) {
        let ssz = snappy_decode(&dir.join("serialized.ssz_snappy"));
        if name.starts_with("ssz_limit/") {
            let result = BeaconState::decompose_pq(&ssz, &SpecConfig::reference());
            assert_eq!(
                result.is_ok(),
                dir.join("roots.yaml").exists(),
                "{name}: {:?}",
                result.err()
            );
            continue;
        }
        // Random SSZ states have unrelated column lengths and out-of-range indices.
        let state: State =
            serde_yml::from_slice(&fs::read(dir.join("value.yaml")).unwrap()).unwrap();
        let validators = pq_validator_keys(&ssz).unwrap();
        assert!(
            validators
                .map(|(key, vrf)| (
                    format!("0x{}", hex::encode(key)),
                    format!("0x{}", hex::encode(vrf))
                ))
                .eq(state.validators.into_iter().map(|v| (v.pubkey, v.vrf_root))),
            "{name}"
        );
        let builders = pq_builder_keys(&ssz).unwrap();
        assert!(
            builders
                .map(|key| format!("0x{}", hex::encode(key)))
                .eq(state.builders.into_iter().map(|b| b.pubkey)),
            "{name}"
        );
    }
}

#[test]
fn izar_beacon_block_body() {
    run_ssz_static("izar", "BeaconBlockBody", BeaconBlockBodyPqView::hash_tree_root);
}

#[test]
fn izar_attestation() {
    run_ssz_static("izar", "Attestation", AttestationPqView::hash_tree_root);
}

#[test]
fn izar_indexed_attestation() {
    run_ssz_static("izar", "IndexedAttestation", IndexedAttestationPqView::hash_tree_root);
}

#[test]
fn izar_attester_slashing() {
    run_ssz_static("izar", "AttesterSlashing", AttesterSlashingPqView::hash_tree_root);
}

#[test]
fn izar_proposer_slashing() {
    run_ssz_static("izar", "ProposerSlashing", ProposerSlashingPqView::hash_tree_root);
}

#[test]
fn izar_execution_requests() {
    run_ssz_static("izar", "ExecutionRequests", ExecutionRequestsPqView::hash_tree_root);
}

#[test]
fn izar_signed_execution_payload_bid() {
    run_ssz_static(
        "izar",
        "SignedExecutionPayloadBid",
        SignedExecutionPayloadBidPqView::hash_tree_root,
    );
}

#[test]
fn izar_signed_execution_payload_envelope() {
    run_ssz_static(
        "izar",
        "SignedExecutionPayloadEnvelope",
        SignedExecutionPayloadEnvelopePqView::hash_tree_root,
    );
}

#[test]
fn izar_execution_payload_envelope() {
    run_ssz_static(
        "izar",
        "ExecutionPayloadEnvelope",
        ExecutionPayloadEnvelopeView::hash_tree_root_pq,
    );
}
