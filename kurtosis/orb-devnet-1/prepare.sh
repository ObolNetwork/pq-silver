#!/usr/bin/env bash
set -euo pipefail
umask 077
mode=${1:-devnet}
[[ $mode == devnet || $mode == orbit ]] || { echo "usage: $0 [devnet|orbit]" >&2; exit 2; }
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
fetch ethereum-genesis-generator 4d789b89a0bed821d722cf85a1c6818cf42833f7
fetch eth-beacon-genesis f25a66cd68252d05e686a1722152b5b5871d4b87
fetch eth2-val-tools a75bec2fb3a8c03887612f56d03e253c9372c401

# Kurtosis 1.22.2 has no PortSpec.host_ip. launch.sh supplies external VCs.
sed -i 's/, host_ip=PUBLIC_HOST_IP//g' ethereum-package/src/shared_utils/shared_utils.star
sed -i '/_cls_that_need_separate_vc = \[/,/^    \]/ { /constants.CL_TYPE.silver,/d; }' \
    ethereum-package/src/participant_network.star

git -C eth-beacon-genesis apply --unidiff-zero "$here/genesis.patch"
git -C ethereum-genesis-generator apply --unidiff-zero "$here/generator.patch"
mv eth-beacon-genesis ethereum-genesis-generator/
cp "$here/requests.sh" ethereum-genesis-generator/
docker build -t ethereum-genesis-generator:orb-v173 ethereum-genesis-generator >&2
make -C eth2-val-tools build >&2
eth2-val-tools/bin/eth2-val-tools mnemonic >mnemonic
sed "s/ORB_MNEMONIC/$(cat mnemonic)/" "$here/../net-pq.yaml" >net.yaml
if [[ $mode == orbit ]]; then
    sed -i 's/CORE_SIZE: "7168"/CORE_SIZE: "112"/; s/ORBIT_SIZE: "1024"/ORBIT_SIZE: "16"/' net.yaml
fi
printf '%s\n' "$PWD"
