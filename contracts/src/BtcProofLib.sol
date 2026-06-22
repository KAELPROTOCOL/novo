// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title BtcProofLib
/// @notice On-chain Bitcoin SPV checks — the Solidity mirror of the Rust
///         reference verifier (`keystone-verifier`). Each public function
///         answers one yes/no question: "is this specific fraud proven by the
///         package?" A challenge succeeds iff exactly one such question is true.
///
/// @dev The proof package uses the same canonical byte layout as the Rust
///      `ProofPackage::encode` (all length prefixes big-endian u32):
///        u32 numHeaders | [80]*n | u32 paymentBlockIndex |
///        u32 txLen | txBytes | u32 merkleIndex | u32 numSiblings | [32]*s
///      `txBytes` MUST be the legacy (txid-preimage) serialization, so the txid
///      is simply dsha256(txBytes). A package that puts SegWit *wire* bytes
///      (marker/flag/witness) in `txBytes` hashes to the wtxid, not the txid,
///      so it fails to reproduce the Merkle root and is defeated by
///      `challengeMerkle`. (The Rust reference rejects it one step earlier, as
///      a non-canonical transaction.)
library BtcProofLib {
    uint256 internal constant HEADER_SIZE = 80;

    error MalformedPackage();
    error HeaderIndexOOB();

    // --------------------------------------------------------------------- //
    //  Package field locator                                                //
    // --------------------------------------------------------------------- //

    struct Located {
        uint256 numHeaders;
        uint256 headersOff; // offset of first header byte
        uint256 paymentBlockIndex;
        uint256 txOff;
        uint256 txLen;
        uint256 merkleIndex;
        uint256 totalTransactions;
        uint256 numSiblings;
        uint256 sibOff; // offset of first sibling byte
    }

    /// @notice Parse the package's variable layout into field offsets, with
    ///         full bounds checking. Reverts on any malformed structure.
    function locate(bytes calldata pkg) internal pure returns (Located memory l) {
        uint256 o = 0;
        l.numHeaders = _u32(pkg, o);
        o += 4;
        if (l.numHeaders == 0) revert MalformedPackage();
        l.headersOff = o;
        o += l.numHeaders * HEADER_SIZE;
        if (o + 4 > pkg.length) revert MalformedPackage();

        l.paymentBlockIndex = _u32(pkg, o);
        o += 4;

        l.txLen = _u32(pkg, o);
        o += 4;
        l.txOff = o;
        o += l.txLen;
        if (o + 8 > pkg.length) revert MalformedPackage();

        l.merkleIndex = _u32(pkg, o);
        o += 4;
        l.totalTransactions = _u32(pkg, o);
        o += 4;
        l.numSiblings = _u32(pkg, o);
        o += 4;
        l.sibOff = o;
        o += l.numSiblings * 32;
        if (o != pkg.length) revert MalformedPackage(); // no trailing bytes

        if (l.paymentBlockIndex >= l.numHeaders) revert MalformedPackage();
    }

    // --------------------------------------------------------------------- //
    //  Fraud tests — each returns true iff the fraud is proven               //
    // --------------------------------------------------------------------- //

    /// @notice True if header `i` does not meet its own proof-of-work target.
    function powFraud(bytes calldata pkg, uint256 i) internal pure returns (bool) {
        Located memory l = locate(pkg);
        if (i >= l.numHeaders) revert HeaderIndexOOB();
        bytes calldata h = _header(pkg, l, i);
        uint256 target = targetFromBits(_bits(h));
        // A zero/negative target can never be met.
        if (target == 0) return true;
        return hashToUint(dsha256(h)) > target;
    }

    /// @notice True if header `i` does not build on its predecessor (header
    ///         `i-1`, or `anchorHash` for `i == 0`).
    function linkageFraud(bytes calldata pkg, uint256 i, bytes32 anchorHash)
        internal
        pure
        returns (bool)
    {
        Located memory l = locate(pkg);
        if (i >= l.numHeaders) revert HeaderIndexOOB();
        bytes32 expectedPrev = i == 0 ? anchorHash : dsha256(_header(pkg, l, i - 1));
        return _prevHash(_header(pkg, l, i)) != expectedPrev;
    }

    /// @notice True if header `i` carries a difficulty other than `expectedBits`.
    /// @dev On a no-retargeting network (regtest) `expectedBits` is the fixed
    ///      checkpoint value, which catches forged low-difficulty chains. The
    ///      mainnet retarget rule is implemented in the Rust reference and is
    ///      required before mainnet deployment.
    function bitsFraud(bytes calldata pkg, uint256 i, uint32 expectedBits)
        internal
        pure
        returns (bool)
    {
        Located memory l = locate(pkg);
        if (i >= l.numHeaders) revert HeaderIndexOOB();
        return _bits(_header(pkg, l, i)) != expectedBits;
    }

    /// @notice True if header `i`'s timestamp does not exceed its median-time-past
    ///         (the median of the 11 preceding block timestamps). The window is
    ///         reconstructed from the checkpoint's recent timestamps for heights
    ///         at or below the checkpoint, and from the package's own headers
    ///         above it — exactly as the Rust reference seeds it.
    function timestampFraud(bytes calldata pkg, uint256 i, uint32[11] memory recents)
        internal
        pure
        returns (bool)
    {
        Located memory l = locate(pkg);
        if (i >= l.numHeaders) revert HeaderIndexOOB();

        // Window of the 11 timestamps preceding header i. For position j, the
        // height is (checkpoint_height + i + j - 10); if i+j <= 10 it is a
        // checkpoint recent (index i+j), otherwise package header (i+j-11).
        uint32[11] memory window;
        for (uint256 j = 0; j < 11; j++) {
            if (i + j <= 10) {
                window[j] = recents[i + j];
            } else {
                window[j] = _time(_header(pkg, l, i + j - 11));
            }
        }
        uint32 mtp = _median11(window);
        return _time(_header(pkg, l, i)) <= mtp;
    }

    /// @notice True if the payment block is not buried under `requiredConfs`.
    function confirmationsFraud(bytes calldata pkg, uint32 requiredConfs)
        internal
        pure
        returns (bool)
    {
        Located memory l = locate(pkg);
        uint256 have = l.numHeaders - l.paymentBlockIndex;
        return have < requiredConfs;
    }

    /// @notice True if the Merkle proof does not place the payment tx under the
    ///         payment block's committed root. Also true if the proof's shape is
    ///         invalid for the block's transaction count, or its odd-node
    ///         duplication is forged (CVE-2012-2459 class) — these are fraud,
    ///         not just a root mismatch.
    function merkleFraud(bytes calldata pkg) internal pure returns (bool) {
        Located memory l = locate(pkg);

        // Shape guards, mirroring the Rust reference.
        if (l.merkleIndex >= l.totalTransactions) return true;
        if (l.numSiblings != _depthFor(l.totalTransactions)) return true;

        bytes32 node = dsha256(pkg[l.txOff:l.txOff + l.txLen]); // txid
        uint256 idx = l.merkleIndex;
        uint256 width = l.totalTransactions;
        for (uint256 k = 0; k < l.numSiblings; k++) {
            bytes32 sib = _bytes32(pkg, l.sibOff + k * 32);
            // The last node of an odd-width level must be hashed with itself.
            bool lastOfOdd = (idx == width - 1) && (width % 2 == 1);
            if (lastOfOdd && sib != node) return true;
            node = (idx & 1 == 0) ? _hashPair(node, sib) : _hashPair(sib, node);
            idx >>= 1;
            width = (width + 1) / 2;
        }
        bytes32 root = _merkleRoot(_header(pkg, l, l.paymentBlockIndex));
        return node != root;
    }

    /// @dev Tree depth implied by a transaction count: ceil-halvings to reach 1.
    function _depthFor(uint256 n) private pure returns (uint256 d) {
        while (n > 1) {
            n = (n + 1) / 2;
            d++;
        }
    }

    /// @notice True if the payment tx has no output paying at least
    ///         `minAmount` sats to `scriptPubKey`.
    function paymentFraud(bytes calldata pkg, bytes calldata scriptPubKey, uint64 minAmount)
        internal
        pure
        returns (bool)
    {
        Located memory l = locate(pkg);
        return !_paysOrder(pkg[l.txOff:l.txOff + l.txLen], scriptPubKey, minAmount);
    }

    // --------------------------------------------------------------------- //
    //  Bitcoin primitives                                                    //
    // --------------------------------------------------------------------- //

    /// @dev Bitcoin's double SHA-256, using the precompile at address 0x2 twice.
    function dsha256(bytes calldata data) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(data)));
    }

    function _hashPair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(abi.encodePacked(a, b))));
    }

    /// @dev Decode Bitcoin's compact nBits to a 256-bit target.
    function targetFromBits(uint32 bits) internal pure returns (uint256) {
        uint256 exponent = bits >> 24;
        uint256 mantissa = bits & 0x007fffff;
        if (bits & 0x00800000 != 0) return 0; // negative target: invalid
        if (exponent <= 3) {
            return mantissa >> (8 * (3 - exponent));
        }
        uint256 shift = 8 * (exponent - 3);
        if (shift >= 256) return 0; // would overflow: treat as invalid
        return mantissa << shift;
    }

    /// @dev A block hash is little-endian; its numeric value is the reverse.
    function hashToUint(bytes32 h) internal pure returns (uint256 v) {
        for (uint256 i = 0; i < 32; i++) {
            v = (v << 8) | uint8(h[i]);
        }
        // `v` is now big-endian-as-stored; reverse to get the LE numeric value.
        return _reverse256(v);
    }

    function _reverse256(uint256 input) private pure returns (uint256 v) {
        v = input;
        // swap bytes
        v = ((v & 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00) >> 8)
            | ((v & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000) >> 16)
            | ((v & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16);
        v = ((v & 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000) >> 32)
            | ((v & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32);
        v = ((v & 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF0000000000000000) >> 64)
            | ((v & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64);
        v = (v >> 128) | (v << 128);
    }

    // --------------------------------------------------------------------- //
    //  Header field readers (header is an 80-byte calldata slice)            //
    // --------------------------------------------------------------------- //

    function _header(bytes calldata pkg, Located memory l, uint256 i)
        private
        pure
        returns (bytes calldata)
    {
        uint256 off = l.headersOff + i * HEADER_SIZE;
        return pkg[off:off + HEADER_SIZE];
    }

    function _prevHash(bytes calldata h) private pure returns (bytes32) {
        return bytes32(h[4:36]);
    }

    function _merkleRoot(bytes calldata h) private pure returns (bytes32) {
        return bytes32(h[36:68]);
    }

    function _bits(bytes calldata h) private pure returns (uint32) {
        // bytes 72..76, little-endian.
        return _u32le(h, 72);
    }

    function _time(bytes calldata h) private pure returns (uint32) {
        // bytes 68..72, little-endian.
        return _u32le(h, 68);
    }

    /// @dev Median of 11 values (insertion sort, then middle element).
    function _median11(uint32[11] memory v) private pure returns (uint32) {
        for (uint256 a = 1; a < 11; a++) {
            uint32 key = v[a];
            uint256 b = a;
            while (b > 0 && v[b - 1] > key) {
                v[b] = v[b - 1];
                b--;
            }
            v[b] = key;
        }
        return v[5];
    }

    // --------------------------------------------------------------------- //
    //  Transaction output scan (legacy serialization)                        //
    // --------------------------------------------------------------------- //

    function _paysOrder(bytes calldata tx_, bytes calldata script, uint64 minAmount)
        private
        pure
        returns (bool)
    {
        uint256 o = 4; // skip version
        uint256 nIn;
        (nIn, o) = _varint(tx_, o);
        for (uint256 i = 0; i < nIn; i++) {
            o += 36; // prev txid (32) + vout (4)
            uint256 sLen;
            (sLen, o) = _varint(tx_, o);
            o += sLen; // scriptSig
            o += 4; // sequence
        }
        uint256 nOut;
        (nOut, o) = _varint(tx_, o);
        for (uint256 i = 0; i < nOut; i++) {
            uint64 value = _u64le(tx_, o);
            o += 8;
            uint256 sLen;
            (sLen, o) = _varint(tx_, o);
            if (value >= minAmount && _slicesEqual(tx_[o:o + sLen], script)) {
                return true;
            }
            o += sLen;
        }
        return false;
    }

    function _slicesEqual(bytes calldata a, bytes calldata b) private pure returns (bool) {
        if (a.length != b.length) return false;
        return keccak256(a) == keccak256(b);
    }

    // --------------------------------------------------------------------- //
    //  Low-level calldata readers (with bounds checks)                       //
    // --------------------------------------------------------------------- //

    function _u32(bytes calldata b, uint256 o) private pure returns (uint256) {
        if (o + 4 > b.length) revert MalformedPackage();
        return uint256(uint32(bytes4(b[o:o + 4]))); // big-endian
    }

    function _u32le(bytes calldata b, uint256 o) private pure returns (uint32 v) {
        if (o + 4 > b.length) revert MalformedPackage();
        v = uint32(uint8(b[o])) | (uint32(uint8(b[o + 1])) << 8) | (uint32(uint8(b[o + 2])) << 16)
            | (uint32(uint8(b[o + 3])) << 24);
    }

    function _u64le(bytes calldata b, uint256 o) private pure returns (uint64 v) {
        if (o + 8 > b.length) revert MalformedPackage();
        for (uint256 i = 0; i < 8; i++) {
            v |= uint64(uint8(b[o + i])) << (8 * uint64(i));
        }
    }

    function _bytes32(bytes calldata b, uint256 o) private pure returns (bytes32) {
        if (o + 32 > b.length) revert MalformedPackage();
        return bytes32(b[o:o + 32]);
    }

    /// @dev Bitcoin CompactSize varint. Returns (value, newOffset).
    function _varint(bytes calldata b, uint256 o) private pure returns (uint256, uint256) {
        if (o >= b.length) revert MalformedPackage();
        uint8 first = uint8(b[o]);
        if (first < 0xfd) return (first, o + 1);
        if (first == 0xfd) {
            if (o + 3 > b.length) revert MalformedPackage();
            return (uint256(uint8(b[o + 1])) | (uint256(uint8(b[o + 2])) << 8), o + 3);
        }
        if (first == 0xfe) {
            uint256 v;
            for (uint256 i = 0; i < 4; i++) v |= uint256(uint8(b[o + 1 + i])) << (8 * i);
            return (v, o + 5);
        }
        uint256 w;
        for (uint256 i = 0; i < 8; i++) w |= uint256(uint8(b[o + 1 + i])) << (8 * i);
        return (w, o + 9);
    }
}
