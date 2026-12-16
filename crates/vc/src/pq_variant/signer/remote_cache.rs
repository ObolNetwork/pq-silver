use std::{
    collections::HashMap,
    io::{self, Read},
    ops::RangeInclusive,
    thread,
    time::Duration,
};

use lean_xmss::internals::N;
use serde::Deserialize;
use silver_common::ssz_view::{VRF_NODE_SIZE, VRFNode, XMSS_PUBKEY_SIZE, XMSSPubkey};

use super::source::{RecordRead, Source};

const METADATA_RECORD_LEN: usize = XMSS_PUBKEY_SIZE + VRF_NODE_SIZE;
const MAX_METADATA_LEN: usize = 1 << 24;
const MAX_RUN: usize = 64;
const MAX_RUN_BYTES: usize = 1 << 20;
const ATTEMPTS: usize = 3;
const RETRY_AFTER: Duration = Duration::from_secs(1);

/// eth2-val-tools pq-keys writes these parameters next to the three
/// account-indexed artifacts. The same seeds give different keys over
/// different ranges. Never assume the old testnet's range or the full tree.
#[derive(Clone, Debug)]
pub struct Ranges {
    pub leaves: RangeInclusive<u32>,
    pub slots: RangeInclusive<u32>,
}

impl Ranges {
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Parameters {
            leanvm: String,
            xmss_leaves: String,
            vrf_slots: String,
        }
        let params: Parameters = serde_json::from_slice(json).map_err(|e| e.to_string())?;
        if params.leanvm != "0.24" {
            return Err(format!("expected leanvm 0.24, found {}", params.leanvm));
        }
        Ok(Self { leaves: interval(&params.xmss_leaves)?, slots: interval(&params.vrf_slots)? })
    }

    pub fn xmss_size(&self) -> usize {
        // leanXMSS caches level 10, including both partial subtrees.
        8 + N * nodes(&self.leaves, 10)
    }

    pub fn vrf_size(&self) -> usize {
        // leanVRF caches the layer halfway up the smallest power-of-two
        // span. Widen before adding one so that "full" has length 2^32.
        let len = u64::from(*self.slots.end() - *self.slots.start()) + 1;
        let height = len.next_power_of_two().ilog2().div_ceil(2);
        VRF_NODE_SIZE + 8 + VRF_NODE_SIZE * nodes(&self.slots, height)
    }
}

fn nodes(interval: &RangeInclusive<u32>, height: u32) -> usize {
    ((interval.end() >> height) - (interval.start() >> height)) as usize + 1
}

fn interval(value: &str) -> Result<RangeInclusive<u32>, String> {
    if value == "full" {
        return Ok(0..=u32::MAX);
    }
    if let Some((first, last)) = value.split_once(':') &&
        let (Ok(first), Ok(last)) = (first.parse::<u32>(), last.parse::<u32>()) &&
        first <= last
    {
        return Ok(first..=last);
    }
    Err(format!("invalid key range {value:?}, expected first:last or full"))
}

pub fn header(range: &RangeInclusive<u32>) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&range.start().to_le_bytes());
    bytes[4..].copy_from_slice(&range.end().to_le_bytes());
    bytes
}

/// An account number in the generated files is independent of a validator's
/// genesis index. The .bin file locates keys, but can never authenticate a
/// public key or root: callers supply both from the genesis registry.
pub struct RemoteCache {
    xmss: Source,
    vrf: Source,
    accounts: HashMap<XMSSPubkey, (usize, VRFNode)>,
}

impl RemoteCache {
    pub fn open(xmss: Option<&str>, vrf: Option<&str>) -> Result<(Self, Vec<u8>), String> {
        let stem = match xmss {
            Some(url) => url.strip_suffix(".xmss").ok_or("expected a .xmss cache")?,
            None => vrf.and_then(|url| url.strip_suffix(".vrf")).ok_or("expected a .vrf cache")?,
        };
        let json = Source::parse(&format!("{stem}.json")).read(4096)?;
        let bin = Source::parse(&format!("{stem}.bin")).read(MAX_METADATA_LEN)?;
        let (records, []) = bin.as_chunks::<METADATA_RECORD_LEN>() else {
            return Err(format!("{stem}.bin is not whole {METADATA_RECORD_LEN}-byte records"));
        };
        let mut accounts = HashMap::new();
        for (account, record) in records.iter().enumerate() {
            if *record == [0; METADATA_RECORD_LEN] {
                continue; // Sparse files have zero records before the first account.
            }
            let (key, root) = record.split_first_chunk().unwrap();
            let root = root.try_into().unwrap();
            if accounts.insert(*key, (account, root)).is_some() {
                return Err(format!("duplicate XMSS public key at account {account}"));
            }
        }
        let xmss = Source::parse(&format!("{stem}.xmss"));
        let vrf = Source::parse(vrf.unwrap_or(&format!("{stem}.vrf")));
        Ok((Self { xmss, vrf, accounts }, json))
    }

    pub fn account(&self, key: &XMSSPubkey, root: &VRFNode) -> Result<usize, String> {
        let &(account, listed) = self.accounts.get(key).ok_or("genesis key missing from .bin")?;
        if listed != *root {
            return Err(format!("VRF root for account {account} differs from genesis"));
        }
        Ok(account)
    }
}

pub enum CacheFile {
    Xmss,
    Vrf,
}

impl RemoteCache {
    /// Group adjacent accounts into bounded HTTP requests. Full keys use a
    /// single record per request. Streaming runs avoids buffering all keys.
    pub fn load_records(
        &self,
        file: CacheFile,
        mut missing: Vec<(usize, usize)>,
        size: usize,
        mut load: impl FnMut(usize, &[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let source = match file {
            CacheFile::Xmss => &self.xmss,
            CacheFile::Vrf => &self.vrf,
        };
        missing.sort_unstable();
        let max = (MAX_RUN_BYTES / size).clamp(1, MAX_RUN);
        let mut remaining = &missing[..];
        while let Some(&(first, _)) = remaining.first() {
            let count = remaining
                .iter()
                .take(max)
                .enumerate()
                .take_while(|(i, (account, _))| *account == first + i)
                .count();
            let (run, rest) = remaining.split_at(count);
            let bytes = match fetch(source, first, count, size)? {
                RecordRead::Range(bytes) => bytes,
                RecordRead::FromStart(reader) => match file {
                    CacheFile::Vrf => return stream_vrf(reader, remaining, size, load),
                    CacheFile::Xmss => {
                        return Err("XMSS cache server must support HTTP Range".into())
                    }
                },
            };
            remaining = rest;
            for (&(_, position), record) in run.iter().zip(bytes.chunks_exact(size)) {
                load(position, record)?;
            }
        }
        Ok(())
    }
}

/// Without range support, read through the last requested VRF account once.
/// A generator file may be sparse and may cover more validators than genesis.
fn stream_vrf(
    mut reader: impl Read,
    remaining: &[(usize, usize)],
    size: usize,
    mut load: impl FnMut(usize, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut next = 0;
    let mut record = vec![0; size];
    for &(account, position) in remaining {
        let gap = account.checked_sub(next).ok_or("duplicate VRF account")?;
        let skip = gap as u64 * size as u64;
        if io::copy(&mut reader.by_ref().take(skip), &mut io::sink()).map_err(|e| e.to_string())? !=
            skip
        {
            return Err(format!("VRF cache ended before account {account}"));
        }
        reader.read_exact(&mut record).map_err(|e| format!("VRF account {account}: {e}"))?;
        load(position, &record)?;
        next = account + 1;
    }
    Ok(())
}

fn fetch(source: &Source, first: usize, count: usize, size: usize) -> Result<RecordRead, String> {
    let len = count * size;
    let start = first.checked_mul(size).ok_or("cache offset overflow")?;
    let end = start.checked_add(len).ok_or("cache offset overflow")?;
    let mut attempt = 1;
    loop {
        match source.read_range(start..end) {
            Ok(RecordRead::Range(bytes)) if bytes.len() != len => {
                return Err(format!("{} bytes, expected {len}", bytes.len()))
            }
            Ok(reply) => return Ok(reply),
            Err(error) if attempt == ATTEMPTS || matches!(source, Source::File(_)) => {
                return Err(error);
            }
            Err(_) => {
                attempt += 1;
                thread::sleep(RETRY_AFTER);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vrf_prefix_skips_gaps_and_stops_at_the_last_needed_record() {
        let missing = [(1, 1), (3, 0)];
        let mut input = &b"--ab--cdtail"[..];
        let mut records = [[0; 2]; 2];
        stream_vrf(&mut input, &missing, 2, |position, bytes| {
            records[position].copy_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(records, [*b"cd", *b"ab"]);
        assert_eq!(input, b"tail");
        for short in [&b"--ab-"[..], &b"--ab--c"[..]] {
            assert!(stream_vrf(short, &missing, 2, |_, _| Ok(())).is_err());
        }
        assert!(stream_vrf(&b"--ab"[..], &[(1, 0), (1, 1)], 2, |_, _| Ok(())).is_err());
    }

    #[test]
    fn record_sizes_match_the_generator() {
        for (range, xmss, vrf) in [
            ("0:65535", 1288, 10288),
            ("0:1048575", 20488, 41008),
            ("full", (80 << 20) + 8, 40 * (1 << 16) + 48),
            ("1023:1024", 8 + 2 * 20, 48 + 2 * 40),
            ("4294967295:4294967295", 28, 88),
        ] {
            let json =
                format!(r#"{{"leanvm":"0.24","xmss_leaves":"{range}","vrf_slots":"{range}"}}"#);
            let parsed = Ranges::parse(json.as_bytes()).unwrap();
            assert_eq!((parsed.xmss_size(), parsed.vrf_size()), (xmss, vrf), "{range}");
        }
    }

    #[test]
    fn rejects_other_releases_malformed_ranges_and_builder_metadata() {
        for json in [
            r#"{"xmss_leaves":"0:15","vrf_slots":"0:255"}"#,
            r#"{"leanvm":"0.23","xmss_leaves":"0:15","vrf_slots":"0:255"}"#,
            r#"{"leanvm":"0.24","xmss_leaves":"0:15"}"#,
            r#"{"leanvm":"0.24","xmss_leaves":"16:15","vrf_slots":"0:255"}"#,
            r#"{"leanvm":"0.24","xmss_leaves":"0:15","vrf_slots":"0:4294967296"}"#,
            r#"{"leanvm":"0.24","xmss_leaves":"0","vrf_slots":"0:255"}"#,
        ] {
            assert!(Ranges::parse(json.as_bytes()).is_err(), "{json}");
        }
    }
}
