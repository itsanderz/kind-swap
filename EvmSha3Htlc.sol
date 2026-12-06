// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title EvmSha3Htlc — Zero-dependency NIST SHA3-256 HTLC for trustless Ki <-> EVM atomic swaps.
/// @notice EVM's built-in keccak256 uses pre-NIST padding (0x01). Kindelia's Hash action
///         (SPEC.md §8, clang/exec.c:exec_hash) uses NIST SHA3-256 (0x06 padding).
///         This contract embeds an exact 32-byte NIST SHA3-256 permutation so the identical
///         32-byte preimage and lockHash unlock both kind-std/htlc.nb and this contract.
contract EvmSha3Htlc {
    struct Swap {
        address sender;
        address recipient;
        bytes32 lockHash;
        uint64 deadline;
        uint256 amount;
        bool settled;
    }

    mapping(bytes32 => Swap) public swaps;

    event Locked(bytes32 indexed swapId, address indexed sender, address indexed recipient, bytes32 lockHash, uint64 deadline, uint256 amount);
    event Claimed(bytes32 indexed swapId, bytes32 preimage);
    event Refunded(bytes32 indexed swapId);

    /// @notice Lock native ETH/coin under a NIST SHA3-256 lockHash matching kind-std/htlc.nb.
    function lock(address recipient, bytes32 lockHash, uint64 deadline) external payable returns (bytes32 swapId) {
        require(msg.value > 0, "amount must be > 0");
        require(recipient != address(0), "zero recipient");
        require(lockHash != bytes32(0), "zero lockHash");
        require(deadline > block.timestamp, "deadline must be in future");

        swapId = keccak256(abi.encodePacked(msg.sender, recipient, lockHash, deadline, msg.value));
        require(swaps[swapId].sender == address(0), "swap already exists");

        swaps[swapId] = Swap({
            sender: msg.sender,
            recipient: recipient,
            lockHash: lockHash,
            deadline: deadline,
            amount: msg.value,
            settled: false
        });
        emit Locked(swapId, msg.sender, recipient, lockHash, deadline, msg.value);
    }

    /// @notice Claim locked funds by revealing the 32-byte preimage whose NIST SHA3-256 equals lockHash.
    function claim(bytes32 swapId, bytes32 preimage) external {
        Swap storage s = swaps[swapId];
        require(s.sender != address(0), "unknown swap");
        require(!s.settled, "already settled");
        require(sha3_256_bytes32(preimage) == s.lockHash, "bad preimage");

        s.settled = true;
        emit Claimed(swapId, preimage);
        (bool ok, ) = s.recipient.call{value: s.amount}("");
        require(ok, "transfer failed");
    }

    /// @notice Refund locked funds to sender once block.timestamp >= deadline.
    function refund(bytes32 swapId) external {
        Swap storage s = swaps[swapId];
        require(s.sender != address(0), "unknown swap");
        require(!s.settled, "already settled");
        require(block.timestamp >= s.deadline, "deadline not reached");

        s.settled = true;
        emit Refunded(swapId);
        (bool ok, ) = s.sender.call{value: s.amount}("");
        require(ok, "transfer failed");
    }

    /// @notice Exact NIST SHA3-256 (FIPS 202, 0x06 domain byte) of a 32-byte input.
    ///         Matches Python hashlib.sha3_256(preimage) and Kindelia clang/hash.c:hash_of(data, 32).
    function sha3_256_bytes32(bytes32 input) public pure returns (bytes32 out) {
        uint64[25] memory a;
        // Load 32-byte input into lanes 0..3 (little-endian 64-bit lanes per FIPS 202)
        uint256 v = uint256(input);
        a[0] = _bswap64(uint64(v >> 192));
        a[1] = _bswap64(uint64(v >> 128));
        a[2] = _bswap64(uint64(v >> 64));
        a[3] = _bswap64(uint64(v));
        // NIST SHA3-256 padding for 32-byte message (rate = 136 bytes = 17 lanes):
        // byte 32 = 0x06 (low byte of lane 4), byte 135 = 0x80 (high byte of lane 16)
        a[4] = 0x0000000000000006;
        a[16] = 0x8000000000000000;

        uint64[24] memory rc = [
            uint64(0x0000000000000001), 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
            0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
            0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
        ];
        uint8[24] memory piln = [
            uint8(10), 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
            15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
        ];
        uint8[24] memory rotc = [
            uint8(1), 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
            27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
        ];

        uint64[5] memory bc;
        unchecked {
            for (uint256 r = 0; r < 24; r++) {
                // Theta
                for (uint256 i = 0; i < 5; i++) {
                    bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
                }
                for (uint256 i = 0; i < 5; i++) {
                    uint64 t = bc[(i + 4) % 5] ^ _rol64(bc[(i + 1) % 5], 1);
                    for (uint256 j = 0; j < 25; j += 5) {
                        a[j + i] ^= t;
                    }
                }
                // Rho and Pi
                uint64 cur = a[1];
                for (uint256 i = 0; i < 24; i++) {
                    uint256 j = piln[i];
                    uint64 tmp = a[j];
                    a[j] = _rol64(cur, rotc[i]);
                    cur = tmp;
                }
                // Chi
                for (uint256 j = 0; j < 25; j += 5) {
                    for (uint256 i = 0; i < 5; i++) bc[i] = a[j + i];
                    for (uint256 i = 0; i < 5; i++) {
                        a[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
                    }
                }
                // Iota
                a[0] ^= rc[r];
            }
        }

        uint256 res = (uint256(_bswap64(a[0])) << 192)
                    | (uint256(_bswap64(a[1])) << 128)
                    | (uint256(_bswap64(a[2])) << 64)
                    | uint256(_bswap64(a[3]));
        out = bytes32(res);
    }

    function _rol64(uint64 x, uint8 s) private pure returns (uint64) {
        unchecked {
            return (x << s) | (x >> (64 - s));
        }
    }

    function _bswap64(uint64 x) private pure returns (uint64) {
        unchecked {
            x = ((x & 0x00000000FFFFFFFF) << 32) | ((x & 0xFFFFFFFF00000000) >> 32);
            x = ((x & 0x0000FFFF0000FFFF) << 16) | ((x & 0xFFFF0000FFFF0000) >> 16);
            x = ((x & 0x00FF00FF00FF00FF) << 8)  | ((x & 0xFF00FF00FF00FF00) >> 8);
            return x;
        }
    }
}
