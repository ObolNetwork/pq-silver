#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
# The Kurtosis image normally ships the surfer alongside the beacon node.
sed 's/silver_surfer/silver-vc/g' Dockerfile |
    docker buildx build --load --target kurtosis --tag silver:orb-v173 \
        --build-arg "SILVER_BUILD_COMMIT=$(git rev-parse --short HEAD)" -f - .
