#!/usr/bin/env python3
"""Zero-dependency verification suite for kind-swap (SHA3-256 HTLC parity & safety)."""

import hashlib
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kind_swap as ks  # noqa: E402


def py_keccak_f1600_sha3_32(preimage: bytes) -> bytes:
    """Reference mirror of EvmSha3Htlc.sol:sha3_256_bytes32 (0x06 padding, 32-byte input)."""
    assert len(preimage) == 32
    M = (1 << 64) - 1
    rol = lambda x, s: ((x << s) | (x >> (64 - s))) & M
    a = [0] * 25
    a[0], a[1], a[2], a[3] = struct.unpack("<4Q", preimage)
    a[4] = 0x06
    a[16] = 0x8000000000000000
    rc = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    piln = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
    rotc = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
    for r in range(24):
        bc = [a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ rol(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                a[j + i] ^= t
        cur = a[1]
        for i in range(24):
            j = piln[i]
            a[j], cur = rol(cur, rotc[i]), a[j]
        for j in range(0, 25, 5):
            bc = a[j:j + 5]
            for i in range(5):
                a[j + i] ^= ((~bc[(i + 1) % 5]) & M) & bc[(i + 2) % 5]
        a[0] ^= rc[r]
    return struct.pack("<4Q", a[0], a[1], a[2], a[3])


class TestKindSwap(unittest.TestCase):
    def test_solidity_sha3_algorithm_matches_nist_sha3_256(self):
        for sample in (bytes(32), bytes(range(32)), os.urandom(32), os.urandom(32)):
            self.assertEqual(py_keccak_f1600_sha3_32(sample), hashlib.sha3_256(sample).digest())
            self.assertEqual(ks.sha3_preimage(sample.hex()), hashlib.sha3_256(sample).hexdigest())

    def test_init_claim_refund_encoding_and_preimage_extraction(self):
        sec = ks.make_secret()
        init = ks.build_init_args("11" * 32, "22" * 32, sec["lock_hash_hex"], 50000, 10_000_000)
        self.assertEqual(len(init["u64_words"]), 14)
        self.assertTrue(init["nanobend_data"].endswith("-$))))))))))))))"))

        claim = ks.build_claim_args(sec["preimage_hex"], sec["lock_hash_hex"])
        self.assertEqual(claim["op"], 1)
        self.assertEqual(len(claim["u64_words"]), 5)

        # Extracting revealed preimage from a Kindelia claim tx body must recover exact secret
        extracted = ks.extract_revealed_preimage(claim["nanobend_data"], sec["lock_hash_hex"])
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["preimage_hex"], sec["preimage_hex"])

        # Wrong preimage must fail closed
        with self.assertRaises(ValueError):
            ks.build_claim_args("00" * 32, sec["lock_hash_hex"])

        # Zero address must fail closed
        with self.assertRaises(ValueError):
            ks.build_init_args("00" * 32, "22" * 32, sec["lock_hash_hex"], 50000, 10_000_000)

        self.assertEqual(ks.build_refund_args()["nanobend_data"], "+(2, -$)")

    def test_asymmetric_timelock_safety(self):
        # Maker on Kindelia with 7200s vs Taker on EVM with 3600s -> 3600s margin >= 1800s PASS
        res = ks.verify_timelocks(1000, 8200, 1700000000, 1700003600, maker_chain="kindelia")
        self.assertTrue(res["safe"])
        self.assertEqual(res["safety_margin_sec"], 3600)

        # Equal or reversed deadlines MUST fail closed (counterparty could race refund)
        with self.assertRaises(ValueError):
            ks.verify_timelocks(1000, 4600, 1700000000, 1700003600, maker_chain="kindelia")
        with self.assertRaises(ValueError):
            ks.verify_timelocks(1000, 900, 1700000000, 1700003600, maker_chain="kindelia")
        # Margin below mandatory 1,800s floor MUST fail closed
        with self.assertRaises(ValueError):
            ks.verify_timelocks(1000, 8200, 1700000000, 1700003600, maker_chain="kindelia", min_margin_sec=0)

    def test_hex_claim_extraction_and_evm_watcher(self):
        import json
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        sec = ks.make_secret()
        words = ks.hex64_to_u64s(sec["preimage_hex"])
        hex_body = f"+(0x1, +(0x{words[0]:x}, +(0x{words[1]:x}, +(0x{words[2]:x}, +(0x{words[3]:x}, -$)))))"
        extracted = ks.extract_revealed_preimage(hex_body, sec["lock_hash_hex"])
        self.assertIsNotNone(extracted)
        self.assertEqual(extracted["preimage_hex"], sec["preimage_hex"])

        swap_id = "0x" + "ab" * 32
        htlc = "0x" + "12" * 20

        class MockEvmRpc(BaseHTTPRequestHandler):
            def log_message(self, *a):
                return
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                assert req["method"] == "eth_getLogs"
                out = json.dumps({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": [{
                        "data": "0x" + sec["preimage_hex"],
                        "transactionHash": "0x" + "cd" * 32,
                        "blockNumber": "0x10",
                    }],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockEvmRpc)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = ks.watch_evm_claimed(f"http://127.0.0.1:{port}", htlc, swap_id, sec["lock_hash_hex"])
            self.assertIsNotNone(res["revealed_preimage"])
            self.assertEqual(res["revealed_preimage"]["preimage_hex"], sec["preimage_hex"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
