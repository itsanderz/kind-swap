---
name: kind-swap-htlc
description: >-
  Agent-native skill for coordinating trustless, zero-custody SHA3-256 HTLC
  atomic swaps between Kindelia (kind-std/htlc.nb) and EVM chains (EvmSha3Htlc.sol).
---

# Kindelia HTLC Atomic Swap Skill

Zero-custody swap workflow between Kindelia (`Ki`) and EVM chains using NIST `SHA3-256` (`0x06` padding) on both sides.

## Safety Laws

1. **Never use EVM `keccak256`:** Kindelia's `Hash` action (`exec.c:exec_hash`) computes NIST `SHA3-256`. Always use `EvmSha3Htlc.sol:sha3_256_bytes32`.
2. **Enforce asymmetric timelocks:** Run `kind_swap.py verify` before locking funds. Maker deadline MUST exceed taker deadline by at least 1,800 seconds.
3. **Verify on-chain before claiming:** Inspect the counterparty contract via `kind_swap.py watch` or `https://api.kiscan.xyz/entry/<addr>` before revealing a preimage.
4. **Never reuse WOTS keys:** Sign Kindelia lock/claim/refund transactions sequentially from a single local wallet.

## Commands

```sh
python3 kind-swap/kind_swap.py secret
python3 kind-swap/kind_swap.py verify --kindelia-tip <H> --kindelia-deadline <D> --evm-now <T> --evm-deadline <E> --maker-chain kindelia
python3 kind-swap/kind_swap.py init-args --sender <S> --recipient <R> --lock-hash <L> --deadline-height <D> --amount-units <U>
python3 kind-swap/kind_swap.py claim-args --preimage <P> --lock-hash <L>
python3 kind-swap/kind_swap.py watch --contract <C> --lock-hash <L>
```
