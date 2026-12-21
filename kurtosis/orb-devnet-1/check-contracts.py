"""Exercise both EIP-8483 request forms against genesis bytecode without an EL."""

import argparse
import hashlib
import json
from pathlib import Path

from eth_tester import EthereumTester, PyEVMBackend
from eth_utils import to_canonical_address
from register import CHAIN_ID, CODE_HASHES, CONTRACT, FEE, requests_for, require


def check_contracts(genesis, calls):
    require(genesis["config"]["chainId"] == CHAIN_ID, "Wrong genesis chain ID")
    state = PyEVMBackend.generate_genesis_state()
    alloc = {address.lower(): account for address, account in genesis["alloc"].items()}
    for address, expected in CODE_HASHES.items():
        code = bytes.fromhex(alloc[address.lower()]["code"][2:])
        require(hashlib.sha256(code).hexdigest() == expected, f"Wrong code at {address}")
        state[to_canonical_address(address)] = {
            "balance": 0,
            "nonce": 1,
            "code": code,
            "storage": {},
        }

    backend = PyEVMBackend(genesis_state=state)
    # The proof binds the BLS and XMSS keys to the EVM's CHAINID.
    backend.chain.__class__.chain_id = CHAIN_ID
    tester = EthereumTester(backend)
    sender = tester.get_accounts()[0]
    for data in (calls[0], calls[1]):
        tx = {
            "from": sender,
            "to": CONTRACT,
            "value": FEE,
            "gas": 2_000_000,
            "data": "0x" + data.hex(),
        }
        receipt = tester.get_transaction_receipt(tester.send_transaction(tx))
        require(receipt["status"] == 1, "Registration contract reverted")
        record = data[:130].ljust(130, bytes(1))
        require(
            receipt["logs"][0]["data"] == sender.lower() + record.hex(),
            "Unexpected registration event",
        )
        print(len(data), "bytes accepted, gas used", receipt["gas_used"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genesis", type=Path)
    parser.add_argument("proofs", type=Path)
    args = parser.parse_args()
    calls = requests_for(map(json.loads, args.proofs.read_text().splitlines()))
    check_contracts(json.loads(args.genesis.read_text()), calls)
