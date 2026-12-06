#!/usr/bin/env python3
"""kind-swap: zero-dependency trustless SHA3-256 HTLC atomic swap CLI for Kindelia.

Pairs with kind-std/htlc.nb (Kindelia, SPEC.md §6, §8, exec.c:278-293) and
EvmSha3Htlc.sol (EVM with inline NIST SHA3-256, 0x06 padding).

Zero custody, zero third-party dependencies (Python 3.8+ stdlib only).
Never holds private keys or signs WOTS transactions; emits exact NanoBend Data
arguments and verifies asymmetric timelocks and revealed preimages.
"""

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.request

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZERO64 = "0" * 64
MIN_TIMELOCK_MARGIN_SEC = 1800  # 30 minutes minimum maker-vs-taker safety buffer


def hex64_to_u64s(h: str) -> tuple[int, int, int, int]:
    h = h.strip().lower()
    if not HEX64_RE.match(h):
        raise ValueError(f"expected 64 hex chars, got {len(h)}")
    return struct.unpack("<4Q", bytes.fromhex(h))


def u64s_to_hex64(words: list[int]) -> str:
    if len(words) != 4 or any(w < 0 or w > 0xFFFFFFFFFFFFFFFF for w in words):
        raise ValueError("expected 4 unsigned 64-bit integers")
    return struct.pack("<4Q", *words).hex()


def encode_nb_data(nums: list[int]) -> str:
    """Encodes a list of U64s as a NanoBend @1 Data list: +(n0, +(n1, ... -$))."""
    for n in nums:
        if n < 0 or n > 0xFFFFFFFFFFFFFFFF:
            raise ValueError(f"u64 out of range: {n}")
    out = "-$"
    for n in reversed(nums):
        out = f"+({n}, {out})"
    return out


def sha3_preimage(preimage_hex: str) -> str:
    """Exact match to kindelia/clang/exec.c:exec_hash on 4 U64 words (32 raw bytes)."""
    words = hex64_to_u64s(preimage_hex)
    raw = struct.pack("<4Q", *words)
    return hashlib.sha3_256(raw).hexdigest()


def make_secret() -> dict:
    raw = os.urandom(32)
    preimage_hex = raw.hex()
    lock_hash = hashlib.sha3_256(raw).hexdigest()
    return {
        "preimage_hex": preimage_hex,
        "preimage_u64s": list(struct.unpack("<4Q", raw)),
        "lock_hash_hex": lock_hash,
        "lock_hash_u64s": list(struct.unpack("<4Q", bytes.fromhex(lock_hash))),
        "evm_lock_hash": "0x" + lock_hash,
        "evm_preimage": "0x" + preimage_hex,
    }


def build_init_args(sender: str, recipient: str, lock_hash: str, deadline_height: int, amount_units: int) -> dict:
    s = sender.strip().lower()
    r = recipient.strip().lower()
    lh = lock_hash.strip().lower().removeprefix("0x")
    for label, v in (("sender", s), ("recipient", r), ("lock_hash", lh)):
        if not HEX64_RE.match(v) or v == ZERO64:
            raise ValueError(f"{label} must be a non-zero 64-hex value")
    if deadline_height <= 0:
        raise ValueError("deadline_height must be > 0")
    if amount_units <= 0:
        raise ValueError("amount_units must be > 0")
    nums = [
        *hex64_to_u64s(s),
        *hex64_to_u64s(r),
        *hex64_to_u64s(lh),
        int(deadline_height),
        int(amount_units),
    ]
    return {
        "sender": s,
        "recipient": r,
        "lock_hash": lh,
        "deadline_height": int(deadline_height),
        "amount_units": int(amount_units),
        "amount_ki": amount_units / 1_000_000,
        "u64_words": nums,
        "nanobend_data": encode_nb_data(nums),
    }


def build_claim_args(preimage_hex: str, expected_lock_hash: str = "") -> dict:
    p = preimage_hex.strip().lower().removeprefix("0x")
    if not HEX64_RE.match(p):
        raise ValueError("preimage must be 64 hex chars (32 bytes)")
    got_hash = sha3_preimage(p)
    if expected_lock_hash:
        exp = expected_lock_hash.strip().lower().removeprefix("0x")
        if got_hash != exp:
            raise ValueError(f"preimage SHA3-256 mismatch: got {got_hash}, expected {exp}")
    nums = [1, *hex64_to_u64s(p)]
    return {
        "op": 1,
        "preimage_hex": p,
        "lock_hash_hex": got_hash,
        "u64_words": nums,
        "nanobend_data": encode_nb_data(nums),
    }


def build_refund_args() -> dict:
    return {"op": 2, "u64_words": [2], "nanobend_data": encode_nb_data([2])}


def verify_timelocks(
    kindelia_tip_height: int,
    kindelia_deadline_height: int,
    evm_now_unix: int,
    evm_deadline_unix: int,
    maker_chain: str = "kindelia",
    min_margin_sec: int = MIN_TIMELOCK_MARGIN_SEC,
) -> dict:
    """Enforces asymmetric HTLC timelocks so maker cannot be raced on refund.

    Kindelia targets 1s blocks, so remaining seconds ~= deadline_height - tip_height.
    The party who locks FIRST (maker) MUST have strictly more remaining time than
    the party who locks SECOND (taker) by at least min_margin_sec.
    """
    ki_rem = int(kindelia_deadline_height) - int(kindelia_tip_height)
    evm_rem = int(evm_deadline_unix) - int(evm_now_unix)
    if ki_rem <= 0:
        raise ValueError(f"Kindelia HTLC already expired (remaining={ki_rem}s)")
    if evm_rem <= 0:
        raise ValueError(f"EVM HTLC already expired (remaining={evm_rem}s)")
    if maker_chain == "kindelia":
        margin = ki_rem - evm_rem
    elif maker_chain == "evm":
        margin = evm_rem - ki_rem
    else:
        raise ValueError("maker_chain must be 'kindelia' or 'evm'")
    safe = margin >= int(min_margin_sec)
    if not safe:
        raise ValueError(
            f"unsafe timelock margin: maker_chain={maker_chain} margin={margin}s < required {min_margin_sec}s "
            f"(kindelia_rem={ki_rem}s, evm_rem={evm_rem}s)"
        )
    return {
        "safe": True,
        "maker_chain": maker_chain,
        "kindelia_remaining_sec": ki_rem,
        "evm_remaining_sec": evm_rem,
        "safety_margin_sec": margin,
    }


CLAIM_WORDS_RE = re.compile(
    r"\+\(\s*1\s*,\s*\+\(\s*(\d+)\s*,\s*\+\(\s*(\d+)\s*,\s*\+\(\s*(\d+)\s*,\s*\+\(\s*(\d+)\s*,\s*-\$\s*\)\s*\)\s*\)\s*\)\s*\)"
)


def extract_revealed_preimage(tx_body: str, expected_lock_hash: str = ""):
    """Extracts a revealed 32-byte preimage from a Kindelia HTLC claim transaction body."""
    if not tx_body:
        return None
    exp = expected_lock_hash.strip().lower().removeprefix("0x") if expected_lock_hash else ""
    for m in CLAIM_WORDS_RE.finditer(tx_body):
        words = [int(m.group(i)) for i in range(1, 5)]
        try:
            pre = u64s_to_hex64(words)
        except ValueError:
            continue
        digest = sha3_preimage(pre)
        if not exp or digest == exp:
            return {"preimage_hex": pre, "evm_preimage": "0x" + pre, "lock_hash_hex": digest}
    return None


def watch_contract(rpc_base: str, contract_addr: str, lock_hash: str = "") -> dict:
    addr = contract_addr.strip().lower()
    if not HEX64_RE.match(addr):
        raise ValueError("contract_addr must be 64 hex chars")
    base = rpc_base.rstrip("/")
    req_info = urllib.request.Request(f"{base}/info", headers={"User-Agent": "kind-swap/0.1.0"})
    req_ent = urllib.request.Request(f"{base}/entry/{addr}", headers={"User-Agent": "kind-swap/0.1.0"})
    with urllib.request.urlopen(req_info, timeout=8) as r:
        info = json.loads(r.read().decode("utf-8"))
    with urllib.request.urlopen(req_ent, timeout=8) as r:
        entry = json.loads(r.read().decode("utf-8"))
    tip = (info.get("best") or {}).get("height", -1)
    revealed = None
    try:
        req_h = urllib.request.Request(f"{base}/history/{addr}", headers={"User-Agent": "kind-swap/0.1.0"})
        with urllib.request.urlopen(req_h, timeout=8) as r:
            hist = json.loads(r.read().decode("utf-8"))
        for row in (hist.get("received") or []) + (hist.get("txs") or []):
            txh = row.get("hash")
            if not txh:
                continue
            with urllib.request.urlopen(urllib.request.Request(f"{base}/tx/{txh}", headers={"User-Agent": "kind-swap/0.1.0"}), timeout=8) as tr:
                tx = json.loads(tr.read().decode("utf-8"))
            found = extract_revealed_preimage(tx.get("body", ""), lock_hash)
            if found:
                found["tx_hash"] = txh
                revealed = found
                break
    except Exception:
        pass
    return {
        "contract": addr,
        "tip_height": tip,
        "kind": entry.get("kind"),
        "balance_units": entry.get("coin", 0),
        "balance_ki": entry.get("coin", 0) / 1_000_000,
        "revealed_preimage": revealed,
    }


def main():
    p = argparse.ArgumentParser(description="Trustless SHA3-256 HTLC atomic swap CLI for Kindelia <-> EVM")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("secret", help="Generate a 32-byte preimage and SHA3-256 lock hash")

    pi = sub.add_parser("init-args", help="Encode NanoBend Data init args for kind-std/htlc.nb")
    pi.add_argument("--sender", required=True)
    pi.add_argument("--recipient", required=True)
    pi.add_argument("--lock-hash", required=True)
    pi.add_argument("--deadline-height", type=int, required=True)
    pi.add_argument("--amount-units", type=int, required=True)

    pc = sub.add_parser("claim-args", help="Encode NanoBend Data claim args (op=1 + preimage)")
    pc.add_argument("--preimage", required=True)
    pc.add_argument("--lock-hash", default="")

    sub.add_parser("refund-args", help="Encode NanoBend Data refund args (op=2)")

    pv = sub.add_parser("verify", help="Verify asymmetric timelock safety margin")
    pv.add_argument("--kindelia-tip", type=int, required=True)
    pv.add_argument("--kindelia-deadline", type=int, required=True)
    pv.add_argument("--evm-now", type=int, required=True)
    pv.add_argument("--evm-deadline", type=int, required=True)
    pv.add_argument("--maker-chain", choices=("kindelia", "evm"), default="kindelia")
    pv.add_argument("--min-margin-sec", type=int, default=MIN_TIMELOCK_MARGIN_SEC)

    pw = sub.add_parser("watch", help="Watch a Kindelia HTLC contract and extract any revealed preimage")
    pw.add_argument("--contract", required=True)
    pw.add_argument("--lock-hash", default="")
    pw.add_argument("--rpc", default="https://api.kiscan.xyz")

    args = p.parse_args()
    try:
        if args.cmd == "secret":
            res = make_secret()
        elif args.cmd == "init-args":
            res = build_init_args(args.sender, args.recipient, args.lock_hash, args.deadline_height, args.amount_units)
        elif args.cmd == "claim-args":
            res = build_claim_args(args.preimage, args.lock_hash)
        elif args.cmd == "refund-args":
            res = build_refund_args()
        elif args.cmd == "verify":
            res = verify_timelocks(
                args.kindelia_tip, args.kindelia_deadline,
                args.evm_now, args.evm_deadline,
                args.maker_chain, args.min_margin_sec,
            )
        elif args.cmd == "watch":
            res = watch_contract(args.rpc, args.contract, args.lock_hash)
        print(json.dumps(res, indent=2))
        return 0
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
