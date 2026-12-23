import json
import sys
from pathlib import Path

from py_lean_pq import XmssSecretKey

first = 2**15 - 512
middle = 2**15
last = middle + 511
key = XmssSecretKey.from_seed_pruned((1).to_bytes(32, "big"), first, last)
other = XmssSecretKey.from_seed_pruned((2).to_bytes(32, "big"), first, last)
message = b"\x22" * 40


def case(name, signature, valid=False, pubkey=key.public_key, msg=message):
    path = Path(sys.argv[1]) / "xmss" / "verify" / "xmss" / name
    path.mkdir(parents=True, exist_ok=True)
    inputs = {"pubkey": pubkey, "message": msg, "signature": signature}
    data = {k: "0x" + v.hex() for k, v in inputs.items()}
    (path / "data.yaml").write_text(json.dumps({"input": data, "output": valid}))


for name, index in [("first", first), ("middle", middle), ("last", last)]:
    case(f"valid_{name}_leaf", key.sign(message, index), True)

signature = key.sign(message, middle)
case("wrong_message", signature, msg=b"\x33" * 40)
case("wrong_pubkey", signature, pubkey=other.public_key)
case("wrong_length", signature[:-1])
case("flipped_byte", signature[:100] + bytes([signature[100] ^ 255]) + signature[101:])
case("leaf_beyond_key", (last + 1).to_bytes(4, "big") + key.sign(message, last)[4:])
