#!/usr/bin/env bash
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$here/../.cache"
work="$(mktemp -d "$here/../.cache/orb.XXXXXX")"
cd "$work"

fetch() {
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "https://github.com/ethpandaops/$1.git" "$2"
    git -C "$1" checkout -q --detach "$2"
}

fetch ethereum-package c1cf02026a6f4b97e3fbb17096e2b699cf307526
fetch ethereum-genesis-generator 352c28164fba8997d2ad08bf82a2bc62760b5927
fetch eth2-val-tools a75bec2fb3a8c03887612f56d03e253c9372c401

# Kurtosis 1.22.2 lacks PortSpec.host_ip. Use its default port binding.
sed -i 's/, host_ip=PUBLIC_HOST_IP//g' ethereum-package/src/shared_utils/shared_utils.star

# Keep the package on its BLS wallet path. Only Izar schedules the transition.
cd ethereum-genesis-generator
sed -i -e '/^PQ_FORK_/d' -e 's/^ATTESTATION_SUBNET_COUNT_PQ:/ATTESTATION_SUBNET_COUNT_IZAR:/' \
    -e 's/^SUBNETS_PER_NODE_PQ:/SUBNETS_PER_NODE_IZAR:/' config-example/cl/config.yaml
sed '2i ENV GOTOOLCHAIN=auto' Dockerfile | docker build -f - \
    --build-arg ETH_BEACON_GENESIS_VERSION=5d4b510316cf72059f3db02b74b133c6be985a7a \
    -t ethereum-genesis-generator:orb-devnet-1 . >&2
cd ..
(cd eth2-val-tools && make build) >&2
tools=eth2-val-tools/bin/eth2-val-tools
mnemonic="$("$tools" mnemonic)"
sed "s/ORB_MNEMONIC/$mnemonic/g" "$here/../net-pq.yaml" >net.yaml
proofs() {
    "$tools" pq-registration --mnemonic="$mnemonic" --chain-id=3151908 \
        --source-min="$1" --source-max="$2" --sweep-threshold="$3" \
        --xmss-leaves=0:1023 --vrf-slots=0:1023
}

# Leave the last 16 accounts of each BLS wallet unregistered.
for first in 0 64 128 192; do
    proofs "$first" "$((first + 16))" 8192
    proofs "$((first + 16))" "$((first + 48))" 2048
done >registrations.jsonl
printf '%s\n' "$PWD"
