# kind-swap

Zero-dependency, zero-custody `SHA3-256` HTLC atomic swap toolkit pairing Kindelia (`kind-std/htlc.nb`, `SPEC.md §6, §8`) with any EVM chain (`EvmSha3Htlc.sol`).

## Limitations

- **Never signs or holds private keys:** Emits exact NanoBend `Data` arguments and verifies timelocks/preimages; signing stays inside your local `kindelia` CLI or EVM wallet.
- **NIST SHA3-256 vs EVM Keccak-256:** EVM's native `keccak256` uses `0x01` padding while Kindelia uses NIST `SHA3-256` (`0x06` padding). `EvmSha3Htlc.sol` embeds an exact 32-byte NIST `SHA3-256` permutation so the same 32-byte secret claims funds on both chains.
- **Timelock discipline:** Always keep the first locker's (maker's) deadline strictly longer than the second locker's (taker's) deadline (`verify` enforces >= 1,800s margin).
- **Testnet status:** Kindelia mainnet has not launched yet; test swaps on testnet only.

## Usage

```sh
python3 kind_swap.py secret
python3 kind_swap.py init-args --sender <64HEX> --recipient <64HEX> --lock-hash <64HEX> --deadline-height 50000 --amount-units 10000000
python3 kind_swap.py verify --kindelia-tip 1000 --kindelia-deadline 8200 --evm-now 1700000000 --evm-deadline 1700003600 --maker-chain kindelia
python3 kind_swap.py claim-args --preimage <64HEX> --lock-hash <64HEX>
python3 kind_swap.py watch --contract <64HEX> --lock-hash <64HEX>
```

## Verification

```sh
python3 test_swap.py
```
