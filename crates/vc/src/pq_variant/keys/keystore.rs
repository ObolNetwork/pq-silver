use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use aes::{
    Aes128, Aes256,
    cipher::{KeyIvInit, StreamCipher},
};
use blst::min_pk::SecretKey;
use hmac::Hmac;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use silver_common::{Error, ssz_view::XMSSPubkey};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::keys::{
    NFKD_MAX_GROWTH, ValidatorKey,
    account_seed::{AccountSeed, check_validator_path},
    pbkdf2,
};

const LIGHTHOUSE_KEYSTORE: &str = "voting-keystore.json";
const VERSION: u32 = 5;
const SCHEME: &str = "leanxmss";

pub(super) fn file(path: PathBuf) -> Option<PathBuf> {
    let file = if path.is_dir() {
        path.join(LIGHTHOUSE_KEYSTORE)
    } else if path.extension().is_some_and(|extension| extension == "json") {
        path
    } else {
        return None
    };
    file.is_file().then_some(file)
}

/// Every ERC-8519 keystore of `entries`, either `*.json` or the Lighthouse
/// layout `<0xpubkey>/voting-keystore.json`, each opened with the password in
/// `secrets/<0xpubkey>`. A keystore whose path is not a validator account on
/// `chain_id` is refused; an empty path is unknown, and accepted.
pub fn load(
    entries: impl Iterator<Item = PathBuf>,
    secrets: &Path,
    chain_id: u64,
) -> Result<Vec<ValidatorKey>, Error> {
    let mut keys = Vec::new();
    let mut readable_passwords = 0;
    for keystore in entries.filter_map(file) {
        let (key, readable) = open(&keystore, secrets, chain_id)
            .map_err(|why| Error::ConfigError(format!("keystore {}: {why}", keystore.display())))?;
        readable_passwords += usize::from(readable);
        keys.push(key);
    }
    if readable_passwords > 0 {
        silver_log::warn!(
            readable_passwords,
            dir = %secrets.display(),
            "keystore passwords others can read"
        );
    }
    Ok(keys)
}

/// Just enough of any keystore to tell a threshold share from a whole key.
#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    scheme: String,
}

#[derive(Deserialize)]
struct Keystore {
    crypto: Crypto,
    #[serde(default)]
    scheme: String,
    pubkey: String,
    path: String,
    version: u32,
}

#[derive(Deserialize)]
struct Crypto {
    kdf: Module<KdfParams>,
    checksum: Module<serde::de::IgnoredAny>,
    cipher: Module<CipherParams>,
}

#[derive(Deserialize)]
struct Module<P> {
    function: String,
    params: P,
    message: String,
}

#[derive(Deserialize)]
struct KdfParams {
    dklen: usize,
    #[serde(default)]
    c: u32,
    #[serde(default)]
    prf: String,
    salt: String,
    #[serde(default)]
    n: u32,
    #[serde(default)]
    r: u32,
    #[serde(default)]
    p: u32,
}

#[derive(Deserialize)]
struct CipherParams {
    iv: String,
}

/// The key, and whether others can read its password file.
fn open(
    keystore_path: &Path,
    secrets: &Path,
    chain_id: u64,
) -> Result<(ValidatorKey, bool), String> {
    let text = fs::read(keystore_path).map_err(|e| e.to_string())?;
    let header: Header = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    if header.scheme == tlxmss::keystore::SCHEME {
        return Err("a threshold leanXMSS share; load it with --distributed".into());
    }
    let keystore: Keystore = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    match keystore.version {
        VERSION => {}
        4 => return Err("version 4 is a BLS keystore; leanXMSS keys need ERC-8519's 5".into()),
        version => return Err(format!("version {version}, expected {VERSION}")),
    }
    if keystore.scheme != SCHEME {
        return Err(format!("scheme {:?}, expected {SCHEME:?}", keystore.scheme));
    }
    if !keystore.path.is_empty() {
        check_validator_path(&keystore.path, chain_id)?;
    }
    let pubkey_hex = keystore.pubkey.trim_start_matches("0x");
    let mut pubkey = [0; size_of::<XMSSPubkey>()];
    hex::decode_to_slice(pubkey_hex, &mut pubkey).map_err(|_| "invalid hex pubkey or length")?;

    let candidates = [secrets.join(format!("0x{pubkey_hex}")), secrets.join(pubkey_hex)];
    let password_path = candidates
        .iter()
        .find(|path| path.is_file())
        .ok_or_else(|| format!("no password for 0x{pubkey_hex} in {}", secrets.display()))?;
    let password = Zeroizing::new(fs::read_to_string(password_path).map_err(|e| e.to_string())?);
    let mode = fs::metadata(password_path).map_err(|e| e.to_string())?.permissions().mode();
    let account_seed = decrypt(&keystore.crypto, &normalised(&password), false)?;
    let key = AccountSeed::new(account_seed).into_key(Some(pubkey), keystore_path.to_owned());
    Ok((key, mode & 0o077 != 0))
}

/// EIP-2335's password processing: NFKD, then without the C0, C1 and Delete
/// control codes.
fn normalised(password: &str) -> Zeroizing<Vec<u8>> {
    let control = |c: &char| matches!(*c as u32, 0x00..=0x1f | 0x7f..=0x9f);
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len() * NFKD_MAX_GROWTH));
    let mut utf8 = [0; 4];
    for c in password.nfkd().filter(|c| !control(c)) {
        bytes.extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
    }
    bytes
}

pub fn bls(path: &Path, secrets: &Path) -> Result<SecretKey, Error> {
    let store: Keystore = serde_json::from_slice(&fs::read(path)?)?;
    let mut public = [0; 48];
    hex::decode_to_slice(store.pubkey.trim_start_matches("0x"), &mut public)
        .map_err(|_| Error::ConfigError("invalid BLS public key".into()))?;
    if store.version != 4 {
        return Err(Error::ConfigError("expected an EIP-2335 version 4 keystore".into()));
    }
    let name = hex::encode(public);
    let password = Zeroizing::new(
        fs::read_to_string(secrets.join(format!("0x{name}")))
            .or_else(|_| fs::read_to_string(secrets.join(name)))?,
    );
    let secret =
        decrypt(&store.crypto, &normalised(&password), true).map_err(Error::ConfigError)?;
    let key = SecretKey::from_bytes(&*secret)
        .map_err(|_| Error::ConfigError("invalid BLS secret key".into()))?;
    if key.sk_to_pk().to_bytes() != public {
        return Err(Error::ConfigError("BLS secret does not match keystore pubkey".into()));
    }
    Ok(key)
}

fn decrypt(crypto: &Crypto, password: &[u8], bls: bool) -> Result<Zeroizing<[u8; 32]>, String> {
    let Crypto { kdf, checksum, cipher } = crypto;
    let len = if bls { 32 } else { 64 };
    let algorithm = if bls { "aes-128-ctr" } else { "aes-256-ctr" };
    if kdf.params.dklen != len || checksum.function != "sha256" || cipher.function != algorithm {
        return Err(format!("expected {len} derived bytes, sha256 and {algorithm}"));
    }
    let hex = |field: &str, text: &str| {
        hex::decode(text.trim_start_matches("0x")).map_err(|_| format!("{field} is not hex"))
    };
    let salt = hex("salt", &kdf.params.salt)?;
    let iv: [u8; 16] =
        hex("iv", &cipher.params.iv)?.try_into().map_err(|_| "iv is not 16 bytes")?;
    let expected = hex("checksum", &checksum.message)?;
    let mut secret = Zeroizing::new(
        <[u8; 32]>::try_from(hex("cipher message", &cipher.message)?)
            .map_err(|_| "secret is not 32 bytes")?,
    );

    let mut key = Zeroizing::new([0; 64]);
    let params = &kdf.params;
    match kdf.function.as_str() {
        "pbkdf2" if params.c == 0 => return Err("pbkdf2 with no rounds".into()),
        "pbkdf2" if params.prf == "hmac-sha256" && params.c > 0 => {
            pbkdf2::<Hmac<Sha256>>(password, &salt, params.c, &mut key[..len]);
        }
        "scrypt"
            if bls &&
                params.n.is_power_of_two() &&
                u64::from(params.n) * u64::from(params.r) <= 1 << 23 &&
                params.p <= 32 =>
        {
            let settings = scrypt::Params::new(params.n.ilog2() as u8, params.r, params.p, len)
                .map_err(|_| "invalid scrypt parameters")?;
            scrypt::scrypt(password, &salt, &settings, &mut key[..len])
                .map_err(|_| "invalid scrypt output")?;
        }
        _ => return Err(format!("unsupported {} parameters", kdf.function)),
    }
    let sum = Sha256::new().chain_update(&key[len / 2..len]).chain_update(*secret).finalize();
    if sum[..] != expected[..] {
        return Err("wrong password: checksum mismatch".into());
    }
    if bls {
        ctr::Ctr128BE::<Aes128>::new_from_slices(&key[..16], &iv)
            .unwrap()
            .apply_keystream(&mut *secret);
    } else {
        ctr::Ctr128BE::<Aes256>::new_from_slices(&key[..32], &iv)
            .unwrap()
            .apply_keystream(&mut *secret);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Shard;

    #[test]
    fn eip_2335_vectors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("voting-keystore.json");
        for vector in [
            r#"{"crypto":{"kdf":{"function":"scrypt","params":{"dklen":32,"n":262144,"p":1,"r":8,"salt":"d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"},"message":""},"checksum":{"function":"sha256","params":{},"message":"d2217fe5f3e9a1e34581ef8a78f7c9928e436d36dacc5e846690a5581e8ea484"},"cipher":{"function":"aes-128-ctr","params":{"iv":"264daa3f303d7259501c93d997d84fe6"},"message":"06ae90d55fe0a6e9c5c3bc5b170827b2e5cce3929ed3f116c2811e6366dfe20f"}},"description":"This is a test keystore that uses scrypt to secure the secret.","pubkey":"9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07","path":"m/12381/60/3141592653/589793238","uuid":"1d85ae20-35c5-4611-98e8-aa14a633906f","version":4}"#,
            r#"{"crypto":{"kdf":{"function":"pbkdf2","params":{"dklen":32,"c":262144,"prf":"hmac-sha256","salt":"d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"},"message":""},"checksum":{"function":"sha256","params":{},"message":"8a9f5d9912ed7e75ea794bc5a89bca5f193721d30868ade6f73043c6ea6febf1"},"cipher":{"function":"aes-128-ctr","params":{"iv":"264daa3f303d7259501c93d997d84fe6"},"message":"cee03fde2af33149775b7223e7845e4fb2c8ae1792e5f99fe9ecf474cc8c16ad"}},"description":"This is a test keystore that uses PBKDF2 to secure the secret.","pubkey":"9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07","path":"m/12381/60/0/0","uuid":"64625def-3331-4eea-ab6f-782f3ed16a83","version":4}"#,
        ] {
            let store: Keystore = serde_json::from_str(vector).unwrap();
            fs::write(&path, vector).unwrap();
            fs::write(dir.path().join(store.pubkey), "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑\n").unwrap();
            let key = bls(&path, dir.path()).unwrap();
            assert_eq!(
                hex::encode(key.to_bytes()),
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
            );
        }
    }

    /// ERC-8519's PBKDF2 test vector: the account seed of ERC-8517's test
    /// case 0, with eth2-val-tools' public key for leaves 0 through 15.
    /// Its password, `𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑`, is `testpassword🔑` once
    /// NFKD-normalised.
    const VECTOR: &str = r#"{
        "crypto": {
            "kdf": {"function": "pbkdf2", "params": {"dklen": 64, "c": 262144, "prf": "hmac-sha256",
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}, "message": ""},
            "checksum": {"function": "sha256", "params": {},
                "message": "a205b2c54f55e442302f1b9757abdb17e218c19ec0c507c15bcaea08022c0168"},
            "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"}
        },
        "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
        "scheme": "leanxmss",
        "pubkey": "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06",
        "path": "m/5326/3600/1/0/0",
        "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
        "version": 5
    }"#;
    const ACCOUNT_SEED: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
    const XMSS_SEED: &str = "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e";
    const PUBKEY: &str =
        "0xa7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06";
    const MAINNET: u64 = 1;

    #[test]
    fn decrypts_the_erc_8519_pbkdf2_vector() {
        let keystore: Keystore = serde_json::from_str(VECTOR).unwrap();
        let secret = decrypt(&keystore.crypto, "testpassword🔑".as_bytes(), false).unwrap();
        assert_eq!(hex::encode(*secret), ACCOUNT_SEED);
        let as_written = normalised("𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑");
        assert_eq!(
            hex::encode(*decrypt(&keystore.crypto, &as_written, false).unwrap()),
            ACCOUNT_SEED
        );
        assert!(decrypt(&keystore.crypto, b"wrong", false).unwrap_err().contains("checksum"));

        let no_rounds: Keystore =
            serde_json::from_str(&VECTOR.replace(r#""c": 262144, "#, "")).unwrap();
        assert!(
            decrypt(&no_rounds.crypto, "testpassword🔑".as_bytes(), false)
                .unwrap_err()
                .contains("rounds")
        );
    }

    #[test]
    fn normalises_the_password_as_eip_2335_asks() {
        assert_eq!(*normalised("pass\x7fword\u{85}\n"), b"password");
        let composed = "caf\u{e9}";
        assert_eq!(*normalised(composed), "cafe\u{301}".as_bytes(), "NFKD decomposes");
        assert_eq!(*normalised("\u{fb01}"), b"fi", "and folds compatibility forms");
    }

    struct Dirs {
        _root: tempfile::TempDir,
        keys: PathBuf,
        secrets: PathBuf,
    }

    /// The vector, edited by `edit`, in the Lighthouse layout.
    fn keystore_dirs(edit: impl FnOnce(String) -> String) -> Dirs {
        let root = tempfile::tempdir().unwrap();
        let (keys, secrets) = (root.path().join("keys"), root.path().join("secrets"));
        fs::create_dir_all(keys.join(PUBKEY)).unwrap();
        fs::create_dir_all(&secrets).unwrap();
        fs::write(keys.join(PUBKEY).join(LIGHTHOUSE_KEYSTORE), edit(VECTOR.into())).unwrap();
        fs::write(secrets.join(PUBKEY), "testpassword🔑\n").unwrap();
        Dirs { _root: root, keys, secrets }
    }

    fn load_dirs(dirs: &Dirs, chain_id: u64) -> Result<Vec<ValidatorKey>, Error> {
        load(Shard::WHOLE.entries(&dirs.keys).unwrap(), &dirs.secrets, chain_id)
    }

    #[test]
    fn loads_the_lighthouse_layout_and_expands_the_account_seed() {
        let dirs = keystore_dirs(|text| text);
        let loaded = load_dirs(&dirs, MAINNET).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(hex::encode(*loaded[0].privkey), XMSS_SEED);
        assert_eq!(loaded[0].pubkey.map(hex::encode), Some(PUBKEY[2..].to_owned()));

        fs::write(dirs.secrets.join(PUBKEY), "wrong").unwrap();
        assert!(matches!(load_dirs(&dirs, MAINNET), Err(Error::ConfigError(_))));
    }

    #[test]
    fn refuses_another_network_role_or_format() {
        let refusal = |dirs: Dirs, chain_id| match load_dirs(&dirs, chain_id) {
            Err(Error::ConfigError(why)) => why,
            _ => panic!("loaded"),
        };
        assert!(refusal(keystore_dirs(|text| text), 560048).contains("not a validator account"));
        let builder = keystore_dirs(|text| text.replace("m/5326/3600/1/0/0", "m/5326/3600/1/1/0"));
        assert!(refusal(builder, MAINNET).contains("not a validator account"));
        let old = keystore_dirs(|text| text.replace(&PUBKEY[2..], &PUBKEY[2..66]));
        assert!(refusal(old, MAINNET).contains("invalid hex pubkey"));
        let bls = keystore_dirs(|text| text.replace(r#""version": 5"#, r#""version": 4"#));
        assert!(refusal(bls, MAINNET).contains("BLS keystore"));
        let scheme = keystore_dirs(|text| text.replace(r#""leanxmss""#, r#""sphincs""#));
        assert!(refusal(scheme, MAINNET).contains("scheme"));
        let share = keystore_dirs(|text| {
            text.replace(r#""leanxmss""#, &format!("{:?}", tlxmss::keystore::SCHEME))
        });
        assert!(refusal(share, MAINNET).contains("--distributed"));

        let unknown_path = keystore_dirs(|text| text.replace("m/5326/3600/1/0/0", ""));
        assert_eq!(load_dirs(&unknown_path, 560048).unwrap().len(), 1, "an empty path is unknown");
    }
}
