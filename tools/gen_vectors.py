"""Writes tests/vectors/guatiao_proofs.json and tests/vectors/exchange.json.

Usage: python gen_vectors.py <vectors dir> <guatiao's remote.json> <guatiao revision>

The exchange vectors come from Python's hmac, an implementation independent of the crate.
The proofs are copied unchanged from the "proofs" section of guatiao's
crates/guatiao-source-remote/tests/vectors/remote.json at the revision named.
"""
import hashlib
import hmac
import json
import struct
import sys

out_dir = sys.argv[1]
guatiao_json = sys.argv[2]
revision = sys.argv[3]

with open(guatiao_json, encoding="utf-8") as handle:
    proofs = json.load(handle)["proofs"]

with open(out_dir + "/guatiao_proofs.json", "w", encoding="utf-8", newline="\n") as handle:
    json.dump(
        {
            "source": "crates/guatiao-source-remote/tests/vectors/remote.json, the \"proofs\" section, copied unchanged",
            "guatiao_revision": revision,
            "description": "HMAC-SHA256 over the key, of the label, the client's nonce and the server's, as guatiao's trusted handshake sends it.",
            "proofs": proofs,
        },
        handle,
        indent=2,
    )
    handle.write("\n")


def mac(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def proof(side, key, c, s, purpose, binding):
    if not purpose and not binding:
        return mac(key, b"guatiao-remote " + side, c, s)
    label = b"coqui-peer-psk v1 " + side
    return mac(
        key, label, c, s, struct.pack(">I", len(purpose)), purpose, struct.pack(">I", len(binding)), binding
    )


key = b"test-key"
c = bytes(range(16))
s = bytes(range(16, 32))


def key_id(purpose):
    if not purpose:
        tag = mac(key, b"coqui-peer-psk v1 key id")
    else:
        tag = mac(key, b"coqui-peer-psk v1 purpose id", struct.pack(">I", len(purpose)), purpose)
    return "sha256:" + hashlib.sha256(tag).hexdigest()


runs = []
for name, purpose, binding in [
    ("guatiao-compatible", b"", b""),
    ("purpose", b"example.org file sync", b""),
    ("binding", b"", b"a TLS exporter value, 32 bytes of it"),
    ("purpose and binding", b"example.org file sync", b"a TLS exporter value, 32 bytes of it"),
    ("a binding of four zero bytes", b"", b"\x00\x00\x00\x00"),
]:
    sp = proof(b"server", key, c, s, purpose, binding)
    cp = proof(b"client", key, c, s, purpose, binding)
    messages = [b"\x01\x01" + c, b"\x01\x02" + s + sp, b"\x01\x03" + cp]
    runs.append(
        {
            "name": name,
            "purpose": purpose.hex(),
            "binding": binding.hex(),
            "key_id": key_id(purpose),
            "messages": [m.hex() for m in messages],
        }
    )

with open(out_dir + "/exchange.json", "w", encoding="utf-8", newline="\n") as handle:
    json.dump(
        {
            "description": "Exchanges of coqui-peer-psk v1 from fixed nonces, written by Python's hmac. Each is three messages: client, server, client. The profile is the one that accepts a key of any length.",
            "key": key.hex(),
            "client_nonce": c.hex(),
            "server_nonce": s.hex(),
            "runs": runs,
        },
        handle,
        indent=2,
    )
    handle.write("\n")
