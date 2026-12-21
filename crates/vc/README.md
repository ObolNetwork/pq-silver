# Running through a live Izar fork

Use the network metadata directory with `IZAR_FORK_EPOCH` set. Supply the usual XMSS key source and leanVM 0.25 ranges or caches.
For a fork after genesis, also pass `--validator-map validators.json --bls-secrets-dir secrets`.

The map is a trusted local JSON array. Each entry binds both keys to the validator index. For example, generate an entry with these fields.

| Field | Value |
| --- | --- |
| `validator_index` | Decimal string |
| `bls_pubkey` | 48 bytes of 0x-prefixed hex |
| `xmss_pubkey` | 40 bytes of 0x-prefixed hex |
| `vrf_root` | 40 bytes of 0x-prefixed hex |
| `keystore` | EIP-2335 version 4 JSON file, relative to the map or absolute |

Use the public keys and roots from your key generator. The map authenticates the caches and supplies the expected registrations.
Keep the map independent of the node being checked. Include only your validators and provide their matching XMSS sources.
Name each BLS password file after the lowercase hex public key, with or without `0x`.

Use `--init-leaf-records` only for new keys. It also creates the BLS signing history.
Pass `--pq-registrations` with **every** previously signed registration proof, including any never submitted.
Keep the same data directory on restart. Never reuse a signing key on another client or recreate lost signing history.

For PQ genesis, omit the map and BLS options. The genesis state authenticates the keys.
