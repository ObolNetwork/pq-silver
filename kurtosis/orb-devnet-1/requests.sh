#!/bin/sh
set -eu
# v1.7.3 uses Heze's seven lists in both the bid and the parent block body.
module=github.com/ethpandaops/go-eth2-client
go mod download "$module"
cp -R "$(go list -m -f '{{.Dir}}' "$module")" ./client
chmod -R u+w ./client
go mod edit -replace "$module=./client"
# Keep distinct Go types for the version switches in spec/all.
for src in client/spec/heze/executionrequests*.go; do
    sed -e 's/^package heze$/package izar/' \
        -e '/^import (/a\    "github.com/ethpandaops/go-eth2-client/spec/heze"' \
        -e 's/ValidatorPQRegistrationRequest/heze.ValidatorPQRegistrationRequest/g' \
        -e 's/BuilderPQRegistrationRequest/heze.BuilderPQRegistrationRequest/g' \
        "$src" >"client/spec/izar/${src##*/}"
done
sed -i '/^\/\/ VoluntaryExits returns/,/^\/\/ ValidatorPQRegistrations returns/{ /^\/\/ ValidatorPQRegistrations returns/!d; }' client/spec/versionedexecutionrequests.go
