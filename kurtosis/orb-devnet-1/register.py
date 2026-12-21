"""Submit EIP-8483 requests on the local orb-devnet-1 network."""

import argparse
import hashlib
import json
import time
from pathlib import Path
from urllib.request import Request, urlopen

from eth_account import Account

CHAIN_ID = 3151908
# Hardhat's public development account zero.
SENDER = Account.from_key("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
CONTRACT = "0x8874C93c00294137fc7f76089058d1cdf40A8483"
VERIFIER = "0x0435CdB9d078c10dD7bf49838f916C1A260c8483"
FEE = 500_000_000_000_000


def request(url, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = Request(url, body, {"Content-Type": "application/json"})
    with urlopen(req, timeout=10) as response:
        return json.load(response)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def requests_for(rows):
    rows = sorted(rows, key=lambda row: row["account"])
    require([r["account"] for r in rows] == list(range(225)), "Expected accounts 0..224")
    calls = []
    for row in rows:
        data = bytes.fromhex(row["calldata"][2:])
        require(
            len(data) == 2394
            and data[:48].hex() == row["bls_pubkey"][2:]
            and data[48:128].hex() == row["pq_data"][2:]
            and int.from_bytes(data[128:130], "little") == 4096
            and data[130:134] == bytes(4),
            f"Bad registration for account {row['account']}",
        )
        calls.append(data)
    # The target must already have a self-registration when Heze handles the source.
    calls[-1] = calls[-1][:48] + bytes(32) + calls[0][:48]
    return calls


def register(el, beacon, calls):
    def rpc(method, *params):
        reply = request(el, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        require("result" in reply, f"{method} failed {reply.get('error')}")
        return reply["result"]

    def head_slot():
        head = request(beacon + "/eth/v1/beacon/headers/head")["data"]
        return int(head["header"]["message"]["slot"])

    require(int(rpc("eth_chainId"), 16) == CHAIN_ID, "Wrong devnet chain ID")
    for address, expected in [
        (CONTRACT, "362eee97237fb944896d2f62e4a823c04eddf92cad6d6b4b1c4e075a48f20414"),
        (VERIFIER, "82fc233ceb6da9c110e8ca99eb4f678e29282aeac05d02bc92e4600d020abcff"),
    ]:
        code = bytes.fromhex(rpc("eth_getCode", address, "latest")[2:])
        require(hashlib.sha256(code).hexdigest() == expected, f"Wrong code at {address}")

    genesis = request(beacon + "/eth/v1/beacon/genesis")["data"]
    spec = request(beacon + "/eth/v1/config/spec")["data"]
    require(int(spec["IZAR_FORK_EPOCH"]) == 5, "Expected Izar at epoch 5")
    slot_seconds = int(spec["SLOT_DURATION_MS"]) / 1000
    start = int(genesis["genesis_time"])
    cutoff = start + 96 * slot_seconds
    validators = request(beacon + "/eth/v1/beacon/states/genesis/validators")["data"]
    require(len(validators) == len(calls), "Wrong genesis validator count")
    for item, data in zip(validators, calls, strict=True):
        validator = item["validator"]
        require(
            validator["pubkey"].lower() == "0x" + data[:48].hex(), "Wrong BLS mnemonic or order"
        )
        require(
            validator["withdrawal_credentials"][-40:].lower() == SENDER.address[2:].lower(),
            "Wrong withdrawal address",
        )

    time.sleep(max(0, start - time.time()))
    require(
        rpc("eth_getTransactionCount", SENDER.address, "pending") == "0x0",
        "Expected a fresh devnet, refusing to resubmit",
    )
    hashes = []
    for nonce, data in enumerate(calls):
        require(time.time() < cutoff, "Registration deadline passed")
        tx = {
            "chainId": CHAIN_ID,
            "nonce": nonce,
            "to": CONTRACT,
            "value": FEE,
            "data": data,
            "gas": 2_000_000,
            "gasPrice": 10_000_000_000,
        }
        signed = SENDER.sign_transaction(tx)
        hashes.append(rpc("eth_sendRawTransaction", "0x" + signed.raw_transaction.hex()))

    # All requests share a sender. Mining the last nonce implies inclusion of its predecessors.
    while time.time() < cutoff:
        if rpc("eth_getTransactionReceipt", hashes[-1]):
            break
        time.sleep(2)
    for index, tx_hash in enumerate(hashes):
        receipt = rpc("eth_getTransactionReceipt", tx_hash)
        require(receipt and receipt["status"] == "0x1", f"Account {index} failed {tx_hash}")

    expected = {i: data[48:128].hex() for i, data in enumerate(calls[:-1])}
    while time.time() < cutoff:
        slot = head_slot()
        if 32 <= slot < 96:
            url = beacon + f"/eth/v1/beacon/states/{slot}/validator_pq_registrations"
            result = request(url, {"ids": [str(i) for i in range(len(calls))]})
            actual = {int(r["validator_index"]): r["pq_data"][2:].lower() for r in result["data"]}
            if actual == expected:
                print(f"All receipts succeeded and 224 self-registrations match at slot {slot}")
                return
        time.sleep(2)
    raise SystemExit("Missing Heze registrations before epoch 3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proofs", type=Path)
    parser.add_argument("el")
    parser.add_argument("beacon")
    args = parser.parse_args()
    calls = requests_for(map(json.loads, args.proofs.read_text().splitlines()))
    register(args.el, args.beacon.rstrip("/"), calls)
