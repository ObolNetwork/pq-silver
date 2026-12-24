#!/usr/bin/env bash
set -euo pipefail
umask 077
enclave=${1:?supply an enclave name}
work=$(realpath "${2:?supply a new prepare.sh directory}")
cd "$work"
mkdir genesis
kurtosis run --enclave "$enclave" "$work/ethereum-package" --args-file "$work/net.yaml" --image-download missing
kurtosis files download "$enclave" el_cl_genesis_data "$work/genesis"

printf '%s\n' '{"leanvm":"0.25","xmss_leaves":"0:1023","vrf_slots":"0:1023"}' >ranges.json
els=(geth reth nethermind reth)
for i in 0 1 2 3; do
    first=$((64 * i))
    node="cl-$((i+1))-silver-${els[i]}"
    mkdir "vc$i"
    docker run -d --network "kt-$enclave" --name "$enclave-vc$i" --shm-size 2g \
        --user "$(id -u):$(id -g)" -e HOME=/data -e LOG_STDOUT=1 -e RUST_LOG=info \
        -v "$work/genesis:/network:ro" -v "$work/mnemonic:/mnemonic:ro" \
        -v "$work/ranges.json:/ranges.json:ro" -v "$work/vc$i:/data" \
        --entrypoint /usr/local/bin/silver-vc silver:orb-v173 \
        --network /network --beacon-node "http://$node:5051" \
        --mnemonic-file /mnemonic --accounts "$first..$((first+64))" \
        --data-dir /data --init-leaf-records --key-ranges /ranges.json \
        --suggested-fee-recipient 0x8943545177806ED17B9F23F0a21ee5948eCaa776
done

keys_loaded() {
    docker logs "$1" 2>&1 | sed -r 's/\x1B\[[0-9;]*[mK]//g' |
        awk -F'keys=' '/validator keys keys=/{sum += $2} END {exit sum != 64}'
}

for i in 0 1 2 3; do
    name="$enclave-vc$i"
    for attempt in {1..60}; do
        [[ $(docker inspect --format '{{.State.Running}}' "$name") == true ]] || break
        keys_loaded "$name" && break
        sleep 1
    done
    keys_loaded "$name" || { echo "Check docker logs $name. Expected 64 keys." >&2; exit 1; }
done
genesis=$(od -An -tu8 -N8 genesis/genesis.ssz)
(( $(date +%s) < genesis )) || { echo "Validator startup missed genesis" >&2; exit 1; }
echo "All four VCs started before genesis at $genesis"
