//! Timing, `cargo test --release -p silver_crypto_simd xmss::bench -- --ignored
//! --nocapture`. Min over trials, a trial being `ITERS` calls; stops after a
//! second without a new min.

use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use super::{LANES, tests::Signed, verify, verify_batch};

const ITERS: u32 = 200;

fn min_ns<T>(mut f: impl FnMut() -> T) -> f64 {
    let mut best = f64::MAX;
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_secs(1) {
        let start = Instant::now();
        for _ in 0..ITERS {
            black_box(f());
        }
        let ns = start.elapsed().as_nanos() as f64 / f64::from(ITERS);
        if ns < best {
            best = ns;
            since = Instant::now();
        }
    }
    best
}

fn report(what: &str, ns: f64) {
    eprintln!("{what:<32} {ns:>10.1} ns");
}

#[test]
#[ignore]
fn verify_distinct_signers() {
    let signed: [Signed; LANES] = std::array::from_fn(|i| Signed::at(i as u32));
    let items = signed.each_ref().map(Signed::item);
    let it = items[0];
    report(
        "verify, single",
        min_ns(|| verify(it.public_key, it.leaf_index, it.message, it.signature)),
    );
    for n in [2, 4, LANES] {
        let mut ok = [false; LANES];
        let per_batch = min_ns(|| verify_batch(&items[..n], &mut ok[..n]));
        assert!(ok[..n].iter().all(|&valid| valid));
        report(&format!("verify_batch of {n}, per sig"), per_batch / n as f64);
    }
}
