use super::ExecutionRequestsPqView;
use crate::{
    merkle::{
        B256, FixedContainer, ZERO_HASH, hash_concat, hash_fixed_bytes, merkleize_padded,
        mix_in_length,
    },
    progressive::active_fields,
    ssz_hash_gloas::{ExecutionRequestsView, RequestCountOutOfBounds},
    ssz_view::{
        BUILDER_PQ_REGISTRATION_REQUEST_SIZE, BUILDER_PREREGISTRATION_REQUEST_SIZE,
        ORBIT_BUILDER_PQ_REGISTRATION_REQUEST_SIZE, ORBIT_VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE, VALIDATOR_PREREGISTRATION_REQUEST_SIZE,
        VOLUNTARY_EXIT_REQUEST_SIZE, VoluntaryExitRequestView, WITHDRAWAL_REQUEST_SIZE,
        XMSS_PUBKEY_SIZE,
    },
};

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// EIP-7916 `merkleize_progressive`, transcribed from the pseudocode.
fn merkleize_progressive_ref(chunks: &[B256], num_leaves: usize) -> B256 {
    if chunks.is_empty() {
        return ZERO_HASH;
    }
    let split = chunks.len().min(num_leaves);
    hash_concat(
        &merkleize_padded(&chunks[..split], num_leaves),
        &merkleize_progressive_ref(&chunks[split..], num_leaves * 4),
    )
}

/// EIP-7495 root: inactive fields are skipped, so `active` lists the field
/// index of each root in `roots`.
fn progressive_container_ref(width: usize, active: &[usize], roots: &[B256]) -> B256 {
    let mut chunks = vec![ZERO_HASH; width];
    let mut mask = ZERO_HASH;
    for (&i, root) in active.iter().zip(roots) {
        chunks[i] = *root;
        mask[i / 8] |= 1 << (i % 8);
    }
    hash_concat(&merkleize_progressive_ref(&chunks, 1), &mask)
}

fn execution_requests<const N: usize>(lists: [Vec<u8>; N]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 4 * lists.len();
    for list in &lists {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += list.len();
    }
    out.extend(lists.into_iter().flatten());
    out
}

#[test]
fn active_fields_clear_gaps() {
    assert_eq!(active_fields(4, &[2])[..2], [0b1011, 0]);
    assert_eq!(active_fields(10, &[])[..2], [0xff, 0b11]);
    assert_eq!(active_fields(13, &[1, 6, 7, 8, 9, 11])[..2], [0b0011_1101, 0b0001_0100]);
}

#[test]
fn execution_requests_include_registrations() {
    let exit_requests = pattern(2 * VOLUNTARY_EXIT_REQUEST_SIZE, 15);
    let validator_preregistrations = pattern(VALIDATOR_PREREGISTRATION_REQUEST_SIZE, 16);
    let mut lists: [Vec<u8>; 10] = Default::default();
    lists[7] = validator_preregistrations.clone();
    lists[9] = exit_requests.clone();
    let requests = execution_requests(lists);

    assert!(ExecutionRequestsPqView::check_canonical(&requests));
    assert_eq!(ExecutionRequestsPqView::check_counts(&requests), Ok(()));
    assert_eq!(ExecutionRequestsPqView::sections(&requests)[9], exit_requests);

    let empty_list = mix_in_length(&ZERO_HASH, 0);
    let exit_roots: Vec<B256> = exit_requests
        .chunks(VOLUNTARY_EXIT_REQUEST_SIZE)
        .map(VoluntaryExitRequestView::hash_tree_root)
        .collect();
    let (pubkey, rest) = validator_preregistrations.split_at(XMSS_PUBKEY_SIZE);
    let (credentials, root) = rest.split_first_chunk().unwrap();
    let vp_root =
        merkleize_padded(&[hash_fixed_bytes(pubkey), *credentials, hash_fixed_bytes(root)], 4);
    let expected = progressive_container_ref(10, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], &[
        empty_list,
        empty_list,
        empty_list,
        empty_list,
        empty_list,
        empty_list,
        empty_list,
        mix_in_length(&merkleize_progressive_ref(&[vp_root], 1), 1),
        empty_list,
        mix_in_length(&merkleize_progressive_ref(&exit_roots, 1), 2),
    ]);
    assert_eq!(ExecutionRequestsPqView::hash_tree_root(&requests), expected);

    let mut lists: [Vec<u8>; 10] = Default::default();
    lists[8] = pattern(5 * BUILDER_PREREGISTRATION_REQUEST_SIZE, 17);
    assert_eq!(
        ExecutionRequestsPqView::check_counts(&execution_requests(lists)),
        Err(RequestCountOutOfBounds { kind: "builder_preregistration", count: 5, max: 4 }),
    );

    let mut lists: [Vec<u8>; 10] = Default::default();
    lists[9] = pattern(VOLUNTARY_EXIT_REQUEST_SIZE + 1, 18);
    assert!(!ExecutionRequestsPqView::check_canonical(&execution_requests(lists)));
}

#[test]
fn registration_widths_and_counts_follow_the_request_fork() {
    fn requests<const N: usize>(i: usize, len: usize) -> Vec<u8> {
        let mut lists: [Vec<u8>; N] = std::array::from_fn(|_| Vec::new());
        lists[i] = vec![0; len];
        execution_requests(lists)
    }

    for (i, heze, orbit, kind) in [
        (
            5,
            VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
            ORBIT_VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
            "validator_pq_registration",
        ),
        (
            6,
            BUILDER_PQ_REGISTRATION_REQUEST_SIZE,
            ORBIT_BUILDER_PQ_REGISTRATION_REQUEST_SIZE,
            "builder_pq_registration",
        ),
    ] {
        assert!(ExecutionRequestsView::check_canonical(&requests::<7>(i, heze)));
        assert!(!ExecutionRequestsPqView::check_canonical(&requests::<10>(i, heze)));
        assert!(!ExecutionRequestsView::check_canonical(&requests::<7>(i, orbit)));
        assert!(ExecutionRequestsPqView::check_canonical(&requests::<10>(i, orbit)));
        assert_eq!(ExecutionRequestsPqView::check_counts(&requests::<10>(i, 1024 * orbit)), Ok(()));
        assert_eq!(
            ExecutionRequestsPqView::check_counts(&requests::<10>(i, 1025 * orbit)),
            Err(RequestCountOutOfBounds { kind, count: 1025, max: 1024 })
        );
    }
}

#[test]
fn pre_fork_root_matches_heze_when_registrations_are_empty() {
    let mut lists: [Vec<u8>; 10] = Default::default();
    lists[1] = pattern(WITHDRAWAL_REQUEST_SIZE, 11);
    let heze = execution_requests::<7>(std::array::from_fn(|i| lists[i].clone()));
    lists[9] = pattern(VOLUNTARY_EXIT_REQUEST_SIZE, 12);
    let pq = execution_requests(lists);
    assert_eq!(
        ExecutionRequestsPqView::compute_pre_fork_execution_requests_root(&pq),
        ExecutionRequestsView::hash_tree_root(&heze)
    );
}
