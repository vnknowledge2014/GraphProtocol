"""Pure-Python cryptographic primitives and verifiers for GAP v1.1 (M8) E2E tests.

Implements:
- Reference pure-Python BLAKE3 (256-bit digest, arbitrary-length Merkle chunk tree)
- RFC 8785 JSON Canonicalization Scheme (JCS)
- Base58btc & multibase (`z...`) + unpadded base64url codecs
- W3C Data Integrity `eddsa-jcs-2022` signing & verification over Ed25519
- `AuditAnchor` v2 (`gap.audit.anchor.v2:`) signing & verification
- `MerkleInclusionProof` verification & tree construction
- `ApprovalProof` (`gap-approval-v1`) signing & verification
"""

from __future__ import annotations

import base64
import copy
import hashlib
import math
import re
import struct
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# ---------------------------------------------------------------------------
# BLAKE3 (256-bit reference implementation)
# ---------------------------------------------------------------------------

_BLAKE3_IV: tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_BLAKE3_MSG_PERM: tuple[int, ...] = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3

_BLOCK_LEN = 64
_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round_fn(state: list[int], m: list[int]) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    chaining_value: list[int],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len,
        flags,
    ]
    m = list(block_words)
    for rnd in range(7):
        _round_fn(state, m)
        if rnd < 6:
            m = [m[i] for i in _BLAKE3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_bytes(block: bytes) -> list[int]:
    padded = block.ljust(_BLOCK_LEN, b"\x00")
    return list(struct.unpack("<16I", padded))


class _Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(
        self,
        input_cv: list[int],
        block_words: list[int],
        counter: int,
        block_len: int,
        flags: int,
    ) -> None:
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> list[int]:
        return _compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

    def root_bytes_32(self) -> bytes:
        words = _compress(
            self.input_cv,
            self.block_words,
            0,
            self.block_len,
            self.flags | _ROOT,
        )
        return struct.pack("<8I", *words[:8])


def _chunk_output(chunk: bytes, chunk_counter: int) -> _Output:
    cv = list(_BLAKE3_IV)
    if not chunk:
        return _Output(
            cv,
            [0] * 16,
            chunk_counter,
            0,
            _CHUNK_START | _CHUNK_END,
        )
    num_blocks = (len(chunk) + _BLOCK_LEN - 1) // _BLOCK_LEN
    for idx in range(num_blocks):
        start = idx * _BLOCK_LEN
        block = chunk[start : start + _BLOCK_LEN]
        flags = 0
        if idx == 0:
            flags |= _CHUNK_START
        if idx == num_blocks - 1:
            flags |= _CHUNK_END
            return _Output(cv, _words_from_bytes(block), chunk_counter, len(block), flags)
        cv = _compress(cv, _words_from_bytes(block), chunk_counter, len(block), flags)[:8]
    raise AssertionError("unreachable")


def _parent_output(left_cv: list[int], right_cv: list[int]) -> _Output:
    return _Output(
        list(_BLAKE3_IV),
        left_cv + right_cv,
        0,
        _BLOCK_LEN,
        _PARENT,
    )


def blake3_hash(data: bytes) -> bytes:
    """Computes the 32-byte (256-bit) BLAKE3 hash of `data`."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("blake3_hash expects bytes-like input")
    buf = bytes(data)
    if len(buf) <= _CHUNK_LEN:
        return _chunk_output(buf, 0).root_bytes_32()

    cv_stack: list[list[int]] = []
    total_chunks = (len(buf) + _CHUNK_LEN - 1) // _CHUNK_LEN
    for chunk_idx in range(total_chunks):
        chunk = buf[chunk_idx * _CHUNK_LEN : (chunk_idx + 1) * _CHUNK_LEN]
        out = _chunk_output(chunk, chunk_idx)
        if chunk_idx == total_chunks - 1:
            # Merge remaining stack entries with the final chunk output.
            final_out = out
            while cv_stack:
                left_cv = cv_stack.pop()
                final_out = _parent_output(left_cv, final_out.chaining_value())
            return final_out.root_bytes_32()

        new_cv = out.chaining_value()
        total_completed = chunk_idx + 1
        while (total_completed & 1) == 0:
            left_cv = cv_stack.pop()
            new_cv = _parent_output(left_cv, new_cv).chaining_value()
            total_completed >>= 1
        cv_stack.append(new_cv)

    raise AssertionError("unreachable")


def blake3_hex(data: bytes) -> str:
    """Computes the 64-character lowercase hexadecimal BLAKE3 digest of `data`."""
    return blake3_hash(data).hex()


# ---------------------------------------------------------------------------
# RFC 8785 JSON Canonicalization Scheme (JCS)
# ---------------------------------------------------------------------------


def _format_jcs_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError(f"JCS forbids non-finite float: {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0 else ""
    av = abs(value)

    # Python's repr(float) emits the shortest round-trip IEEE-754 decimal string.
    raw = repr(av)
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e")
        exp = int(exp_str)
        digits = mantissa_str.replace(".", "")
        n = exp
        digits = digits.rstrip("0") or "0"
    else:
        if "." in raw:
            int_part, frac_part = raw.split(".")
            if int_part != "0":
                n = len(int_part) - 1
                digits = (int_part + frac_part).rstrip("0")
            else:
                stripped = frac_part.lstrip("0")
                leading_zeros = len(frac_part) - len(stripped)
                n = -(leading_zeros + 1)
                digits = stripped.rstrip("0")
        else:
            n = len(raw) - 1
            digits = raw.rstrip("0") or "0"

    # RFC 8785 §3.2.2.3 (ES6 Number.prototype.toString)
    k = len(digits)
    if k <= n + 1 <= 21:
        return sign + digits + ("0" * (n + 1 - k))
    if 0 < n + 1 <= 21:
        return sign + digits[: n + 1] + "." + digits[n + 1 :]
    if -6 < n + 1 <= 0:
        return sign + "0." + ("0" * (-(n + 1))) + digits
    if k == 1:
        exp_sign = "+" if n >= 0 else "-"
        return f"{sign}{digits}e{exp_sign}{abs(n)}"
    exp_sign = "+" if n >= 0 else "-"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{abs(n)}"


def _escape_jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _write_jcs(val: Any, out: list[str]) -> None:
    if val is None:
        out.append("null")
    elif isinstance(val, bool):
        out.append("true" if val else "false")
    elif isinstance(val, int):
        out.append(str(val))
    elif isinstance(val, float):
        out.append(_format_jcs_float(val))
    elif isinstance(val, str):
        out.append(_escape_jcs_string(val))
    elif isinstance(val, (list, tuple)):
        out.append("[")
        for idx, item in enumerate(val):
            if idx > 0:
                out.append(",")
            _write_jcs(item, out)
        out.append("]")
    elif isinstance(val, dict):
        out.append("{")
        # RFC 8785 §3.2.3: sort object keys by UTF-16 code units.
        items = sorted(val.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        for idx, (k, v) in enumerate(items):
            if not isinstance(k, str):
                raise TypeError(f"JCS object keys must be strings, got {type(k).__name__}")
            if idx > 0:
                out.append(",")
            out.append(_escape_jcs_string(k))
            out.append(":")
            _write_jcs(v, out)
        out.append("}")
    else:
        raise TypeError(f"Unsupported type for JCS serialization: {type(val).__name__}")


def jcs_dumps(obj: Any) -> str:
    """Serializes `obj` according to RFC 8785 JSON Canonicalization Scheme (JCS)."""
    out: list[str] = []
    _write_jcs(obj, out)
    return "".join(out)


# ---------------------------------------------------------------------------
# Base58btc, Multibase, and Base64url codecs
# ---------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}


def b58encode(data: bytes) -> str:
    """Encodes raw bytes into base58btc."""
    if not data:
        return ""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append(_B58_ALPHABET[0])
        else:
            break
    return "".join(reversed(chars))


def b58decode(encoded: str) -> bytes:
    """Decodes base58btc string into raw bytes."""
    if not encoded:
        return b""
    num = 0
    for ch in encoded:
        if ch not in _B58_MAP:
            raise ValueError(f"Invalid base58btc character: {ch!r}")
        num = num * 58 + _B58_MAP[ch]
    leading_zeros = 0
    for ch in encoded:
        if ch == _B58_ALPHABET[0]:
            leading_zeros += 1
        else:
            break
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    return (b"\x00" * leading_zeros) + raw


def multibase_b58_encode(data: bytes) -> str:
    """Encodes bytes using multibase base58btc prefix `z`."""
    return "z" + b58encode(data)


def multibase_b58_decode(encoded: str) -> bytes:
    """Decodes a `z...` multibase base58btc string."""
    if not isinstance(encoded, str) or not encoded.startswith("z"):
        raise ValueError("Expected multibase base58btc string starting with 'z'")
    return b58decode(encoded[1:])


_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")


def base64url_encode(data: bytes) -> str:
    """Encodes bytes using unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(encoded: str) -> bytes:
    """Decodes unpadded (or padded) URL-safe base64 string strictly."""
    if not isinstance(encoded, str) or not _B64URL_RE.fullmatch(encoded):
        raise ValueError("Invalid base64url characters")
    if "=" in encoded:
        if len(encoded) % 4 != 0:
            raise ValueError("Invalid padded base64url length")
        return base64.urlsafe_b64decode(encoded)
    if len(encoded) % 4 == 1:
        raise ValueError("Invalid unpadded base64url length")
    padding = (-len(encoded)) % 4
    return base64.urlsafe_b64decode(encoded + ("=" * padding))


# ---------------------------------------------------------------------------
# Ed25519 Key Helpers
# ---------------------------------------------------------------------------


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generates an Ed25519 keypair returning `(raw_32_privkey, raw_32_pubkey)`."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def export_ed25519_pubkey_pem(pubkey_bytes: bytes) -> bytes:
    """Exports raw 32-byte Ed25519 public key as SubjectPublicKeyInfo PEM."""
    pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_ed25519_pubkey_pem(pem_bytes: bytes | str) -> bytes:
    """Loads raw 32-byte Ed25519 public key from PEM."""
    raw = pem_bytes.encode("utf-8") if isinstance(pem_bytes, str) else pem_bytes
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("PEM does not contain an Ed25519 public key")
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def export_ed25519_pubkey_jwk(pubkey_bytes: bytes, kid: str | None = None) -> dict[str, Any]:
    """Exports raw 32-byte Ed25519 public key as an OKP JWK."""
    jwk: dict[str, Any] = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64url_encode(pubkey_bytes),
    }
    if kid is not None:
        jwk["kid"] = kid
    return jwk


def load_ed25519_pubkey_jwk(jwk: dict[str, Any]) -> bytes:
    """Loads raw 32-byte Ed25519 public key from an OKP JWK."""
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise ValueError("Expected OKP/Ed25519 JWK")
    raw = base64url_decode(jwk["x"])
    if len(raw) != 32:
        raise ValueError("Ed25519 public key JWK 'x' must decode to 32 bytes")
    return raw


# ---------------------------------------------------------------------------
# W3C Data Integrity `eddsa-jcs-2022` (REC-001, REC-002, REC-003)
# ---------------------------------------------------------------------------

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_U64_STR_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def _eddsa_jcs_2022_signing_input(
    unsecured_doc: dict[str, Any],
    proof_options: dict[str, Any],
) -> bytes:
    options_hash = hashlib.sha256(jcs_dumps(proof_options).encode("utf-8")).digest()
    doc_hash = hashlib.sha256(jcs_dumps(unsecured_doc).encode("utf-8")).digest()
    return options_hash + doc_hash


def sign_w3c_eddsa_jcs_2022(
    vc_without_proof: dict[str, Any],
    privkey_bytes: bytes,
    verification_method: str,
    created: str,
    *,
    proof_purpose: str = "assertionMethod",
    include_context_in_proof_options: bool = True,
) -> dict[str, Any]:
    """Signs a W3C VC v2.0 document using `DataIntegrityProof` `eddsa-jcs-2022`.

    Produces the exact 64-byte signing input:
        `SHA-256(JCS(proofOptions)) || SHA-256(JCS(unsecuredDocument))`
    with zero custom prefix, encoding `proofValue` as `z<base58btc>`.
    """
    unsecured = copy.deepcopy(vc_without_proof)
    unsecured.pop("proof", None)

    proof_options: dict[str, Any] = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": verification_method,
        "proofPurpose": proof_purpose,
        "created": created,
    }
    if include_context_in_proof_options and "@context" in unsecured:
        proof_options["@context"] = copy.deepcopy(unsecured["@context"])

    signing_bytes = _eddsa_jcs_2022_signing_input(unsecured, proof_options)
    priv = Ed25519PrivateKey.from_private_bytes(privkey_bytes)
    sig = priv.sign(signing_bytes)

    proof = dict(proof_options)
    proof.pop("@context", None)
    proof["proofValue"] = multibase_b58_encode(sig)

    signed_vc = copy.deepcopy(unsecured)
    signed_vc["proof"] = proof
    return signed_vc


def verify_w3c_eddsa_jcs_2022(
    vc: dict[str, Any],
    pubkey_bytes: bytes,
    *,
    include_context_in_proof_options: bool = True,
    allow_base64url_multibase: bool = False,
) -> bool:
    """Verifies a W3C VC v2.0 `eddsa-jcs-2022` signature against `pubkey_bytes`."""
    if not isinstance(vc, dict):
        return False
    proof = vc.get("proof")
    if not isinstance(proof, dict):
        return False
    if proof.get("type") != "DataIntegrityProof":
        return False
    if proof.get("cryptosuite") != "eddsa-jcs-2022":
        return False
    if proof.get("proofPurpose") != "assertionMethod":
        return False

    proof_value = proof.get("proofValue")
    if not isinstance(proof_value, str) or len(proof_value) < 2:
        return False

    try:
        if proof_value.startswith("z"):
            sig = multibase_b58_decode(proof_value)
        elif allow_base64url_multibase and proof_value.startswith("u"):
            sig = base64url_decode(proof_value[1:])
        else:
            return False
    except ValueError:
        return False

    if len(sig) != 64:
        return False

    unsecured = copy.deepcopy(vc)
    unsecured.pop("proof", None)

    proof_options = copy.deepcopy(proof)
    proof_options.pop("proofValue", None)
    if include_context_in_proof_options and "@context" in unsecured and "@context" not in proof_options:
        proof_options["@context"] = copy.deepcopy(unsecured["@context"])

    try:
        signing_bytes = _eddsa_jcs_2022_signing_input(unsecured, proof_options)
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        pub.verify(sig, signing_bytes)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


# ---------------------------------------------------------------------------
# AuditAnchor v2 & MerkleInclusionProof (REC-004, REC-008)
# ---------------------------------------------------------------------------

ANCHOR_V2_DOMAIN_SEPARATOR = b"gap.audit.anchor.v2:"


_U64_MAX = (1 << 64) - 1


def _normalize_anchor_v2_body(anchor: dict[str, Any]) -> dict[str, Any]:
    """Extracts the canonical 8-field AuditAnchor v2 signing object."""
    def _pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in anchor:
                return anchor[k]
        return default

    anchored_at = _pick("anchored_at", "anchoredAt")
    chain_commitment = _pick("chain_commitment", "chainCommitment")
    chain_id = _pick("chain_id", "chainId", default=None)
    epoch_merkle_root_hex = _pick("epoch_merkle_root_hex", "epochMerkleRootHex")
    epoch_start_seq = _pick("epoch_start_seq", "epochStartSeq")
    head_hash_hex = _pick("head_hash_hex", "headHashHex")
    head_seq = _pick("head_seq", "headSeq")
    key_id = _pick("key_id", "keyId")

    for req_str_field, val in (
        ("anchored_at", anchored_at),
        ("key_id", key_id),
    ):
        if not isinstance(val, str) or not val:
            raise ValueError(f"AuditAnchor v2 missing/invalid {req_str_field}")

    for hex_field, val in (
        ("chain_commitment", chain_commitment),
        ("epoch_merkle_root_hex", epoch_merkle_root_hex),
        ("head_hash_hex", head_hash_hex),
    ):
        if not isinstance(val, str) or not _HEX64_RE.match(val):
            raise ValueError(f"AuditAnchor v2 {hex_field} must be 64-char lowercase hex")

    for u64_field, val in (
        ("epoch_start_seq", epoch_start_seq),
        ("head_seq", head_seq),
    ):
        if not isinstance(val, str) or not _U64_STR_RE.match(val):
            raise ValueError(f"AuditAnchor v2 {u64_field} must be canonical base-10 string")
        if int(val) > _U64_MAX:
            raise ValueError(f"AuditAnchor v2 {u64_field} exceeds u64::MAX")

    if int(epoch_start_seq) > int(head_seq):
        raise ValueError("AuditAnchor v2 epoch_start_seq cannot exceed head_seq")

    if chain_id is not None and not isinstance(chain_id, str):
        raise ValueError("AuditAnchor v2 chain_id must be string or null")

    body: dict[str, Any] = {
        "anchored_at": anchored_at,
        "chain_commitment": chain_commitment,
        "chain_id": chain_id,
        "epoch_merkle_root_hex": epoch_merkle_root_hex,
        "epoch_start_seq": epoch_start_seq,
        "head_hash_hex": head_hash_hex,
        "head_seq": head_seq,
        "key_id": key_id,
    }
    return body


def sign_audit_anchor_v2(
    anchor_body: dict[str, Any],
    privkey_bytes: bytes,
    *,
    camel_case: bool = False,
) -> dict[str, Any]:
    """Signs an `AuditAnchor` v2 checkpoint using `"gap.audit.anchor.v2:" || JCS(body)`."""
    canonical_body = _normalize_anchor_v2_body(anchor_body)
    payload = ANCHOR_V2_DOMAIN_SEPARATOR + jcs_dumps(canonical_body).encode("utf-8")
    priv = Ed25519PrivateKey.from_private_bytes(privkey_bytes)
    sig_b64 = base64.b64encode(priv.sign(payload)).decode("ascii")

    if camel_case:
        return {
            "anchoredAt": canonical_body["anchored_at"],
            "chainCommitment": canonical_body["chain_commitment"],
            "chainId": canonical_body["chain_id"],
            "epochMerkleRootHex": canonical_body["epoch_merkle_root_hex"],
            "epochStartSeq": canonical_body["epoch_start_seq"],
            "headHashHex": canonical_body["head_hash_hex"],
            "headSeq": canonical_body["head_seq"],
            "keyId": canonical_body["key_id"],
            "anchorSignatureB64": sig_b64,
        }
    out = dict(canonical_body)
    out["signature_b64"] = sig_b64
    return out


def verify_audit_anchor_v2(anchor: dict[str, Any], pubkey_bytes: bytes) -> bool:
    """Verifies an `AuditAnchor` v2 Ed25519 signature and canonical field formats."""
    if not isinstance(anchor, dict):
        return False
    sig_str = anchor.get("anchorSignatureB64") or anchor.get("signature_b64") or anchor.get("signature")
    if not isinstance(sig_str, str) or not sig_str:
        return False
    try:
        canonical_body = _normalize_anchor_v2_body(anchor)
        payload = ANCHOR_V2_DOMAIN_SEPARATOR + jcs_dumps(canonical_body).encode("utf-8")
        # Support both standard base64 and unpadded base64url cleanly
        try:
            sig = base64.b64decode(sig_str, validate=True)
        except Exception:
            sig = base64url_decode(sig_str)
        if len(sig) != 64:
            return False
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        pub.verify(sig, payload)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def build_merkle_tree_and_proof(
    leaf_hashes_hex: list[str],
    leaf_index: int,
) -> tuple[str, list[dict[str, str]]]:
    """Computes the BLAKE3 binary Merkle root and inclusion proof for `leaf_index`."""
    if not leaf_hashes_hex:
        raise ValueError("Merkle tree requires at least 1 leaf")
    if leaf_index < 0 or leaf_index >= len(leaf_hashes_hex):
        raise IndexError(f"leaf_index {leaf_index} out of range [0, {len(leaf_hashes_hex)})")
    for h in leaf_hashes_hex:
        if not isinstance(h, str) or not _HEX64_RE.match(h):
            raise ValueError(f"Invalid leaf hash hex: {h!r}")

    level = [bytes.fromhex(h) for h in leaf_hashes_hex]
    idx = leaf_index
    proof: list[dict[str, str]] = []

    while len(level) > 1:
        next_level: list[bytes] = []
        for pos in range(0, len(level), 2):
            if pos + 1 < len(level):
                left = level[pos]
                right = level[pos + 1]
                parent = blake3_hash(left + right)
                next_level.append(parent)
                if idx == pos:
                    proof.append({"position": "right", "hash": right.hex()})
                    idx = len(next_level) - 1
                elif idx == pos + 1:
                    proof.append({"position": "left", "hash": left.hex()})
                    idx = len(next_level) - 1
            else:
                # Odd trailing node promoted cleanly to next level.
                next_level.append(level[pos])
                if idx == pos:
                    idx = len(next_level) - 1
        level = next_level

    return level[0].hex(), proof


def _expected_merkle_directions(leaf_index: int, tree_size: int) -> list[str]:
    """Derives the exact `(position)` step sequence for `leaf_index` in a `tree_size`-leaf tree."""
    if tree_size < 1 or leaf_index < 0 or leaf_index >= tree_size:
        raise ValueError(f"Invalid leaf_index={leaf_index} for tree_size={tree_size}")
    dirs: list[str] = []
    idx = leaf_index
    n = tree_size
    while n > 1:
        if idx == n - 1 and (n % 2 == 1):
            pass
        elif idx % 2 == 0:
            dirs.append("right")
        else:
            dirs.append("left")
        idx //= 2
        n = (n + 1) // 2
    return dirs


def verify_merkle_inclusion(
    leaf_hex: str,
    audit_seq: int,
    epoch_start_seq: int,
    root_hex: str,
    proof: list[dict[str, str]] | list[str],
    *,
    head_seq: int | None = None,
    leaf_index: int | None = None,
) -> bool:
    """Verifies a BLAKE3 `MerkleInclusionProof` against `root_hex`.

    Supports both `spec/10-receipts.md` `siblingHashes: list[str]` (requires `head_seq`)
    and `list[{"position": "left"|"right", "hash": <hex64>}]`.
    """
    if not (isinstance(leaf_hex, str) and isinstance(root_hex, str)):
        return False
    if not (_HEX64_RE.match(leaf_hex) and _HEX64_RE.match(root_hex)):
        return False
    if isinstance(audit_seq, bool) or isinstance(epoch_start_seq, bool):
        return False
    if audit_seq < 0 or epoch_start_seq < 0 or audit_seq < epoch_start_seq:
        return False
    if head_seq is not None:
        if isinstance(head_seq, bool) or head_seq < epoch_start_seq or audit_seq > head_seq:
            return False

    expected_idx = audit_seq - epoch_start_seq
    if leaf_index is not None:
        if isinstance(leaf_index, bool) or leaf_index != expected_idx:
            return False
    if not isinstance(proof, list):
        return False

    expected_dirs: list[str] | None = None
    if head_seq is not None:
        tree_size = head_seq - epoch_start_seq + 1
        expected_dirs = _expected_merkle_directions(expected_idx, tree_size)
        if len(proof) != len(expected_dirs):
            return False

    current = bytes.fromhex(leaf_hex)
    if all(isinstance(step, str) for step in proof):
        if expected_dirs is None:
            return False
        for sibling_hex, position in zip(proof, expected_dirs, strict=True):
            if not _HEX64_RE.match(sibling_hex):
                return False
            sibling = bytes.fromhex(sibling_hex)
            if position == "left":
                current = blake3_hash(sibling + current)
            else:
                current = blake3_hash(current + sibling)
        return current.hex() == root_hex

    if not all(isinstance(step, dict) for step in proof):
        return False

    for step_idx, step in enumerate(proof):
        position = step.get("position")
        sibling_hex = step.get("hash")
        if position not in ("left", "right"):
            return False
        if expected_dirs is not None and position != expected_dirs[step_idx]:
            return False
        if not isinstance(sibling_hex, str) or not _HEX64_RE.match(sibling_hex):
            return False
        sibling = bytes.fromhex(sibling_hex)
        if position == "left":
            current = blake3_hash(sibling + current)
        else:
            current = blake3_hash(current + sibling)

    return current.hex() == root_hex


# ---------------------------------------------------------------------------
# ApprovalProof (`gap-approval-v1`, crates/gap-exec/src/mutate/approval.rs)
# ---------------------------------------------------------------------------

APPROVAL_PROOF_DOMAIN = b"gap-approval-v1"


def canonical_args_hash(operation: str, args: Any) -> bytes:
    """Computes `blake3(operation || 0x00 || JCS(args))` matching `approval.rs`."""
    canonical = jcs_dumps(args).encode("utf-8")
    return blake3_hash(operation.encode("utf-8") + b"\x00" + canonical)


def _approval_proof_signing_bytes(
    approval_id: str,
    decided_by: str,
    secs: int,
    nanos: int,
    operation: str,
    args_hash: bytes,
    idempotency_key: str,
) -> bytes:
    return (
        APPROVAL_PROOF_DOMAIN
        + b"\x00"
        + approval_id.encode("utf-8")
        + b"\x00"
        + decided_by.encode("utf-8")
        + b"\x00"
        + struct.pack("<qi", secs, nanos)
        + b"\x00"
        + operation.encode("utf-8")
        + b"\x00"
        + args_hash.hex().encode("ascii")
        + b"\x00"
        + idempotency_key.encode("utf-8")
    )


_RFC3339_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$"
)


def _format_rfc3339_utc(secs: int, nanos: int) -> str:
    if nanos < 0 or nanos >= 1_000_000_000:
        raise ValueError("decided_at_nanos must be in 0..999_999_999")
    dt = datetime.fromtimestamp(secs, tz=timezone.utc)
    if nanos:
        frac = f"{nanos:09d}".rstrip("0")
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_decided_at(decided_at: Any) -> tuple[int, int]:
    if isinstance(decided_at, dict):
        raw_secs = decided_at.get("seconds", 0)
        raw_nanos = decided_at.get("nanos", 0)
        if isinstance(raw_secs, bool) or isinstance(raw_nanos, bool):
            raise ValueError("Timestamp seconds/nanos cannot be bool")
        secs = int(raw_secs)
        nanos = int(raw_nanos)
        if nanos < 0 or nanos >= 1_000_000_000:
            raise ValueError("Timestamp nanos out of range")
        return secs, nanos
    if isinstance(decided_at, str):
        m = _RFC3339_RE.fullmatch(decided_at)
        if not m:
            raise ValueError(f"Invalid RFC 3339 timestamp: {decided_at!r}")
        base_str, frac_str, tz_str = m.groups()
        dt = datetime.fromisoformat(f"{base_str}{'+00:00' if tz_str == 'Z' else tz_str}")
        secs = int(dt.timestamp())
        nanos = int(frac_str.ljust(9, "0")) if frac_str else 0
        return secs, nanos
    raise ValueError("decided_at must be an RFC 3339 string or {seconds, nanos} dict")


def sign_approval_proof(
    privkey_bytes: bytes,
    approval_id: str,
    decided_by: str,
    operation: str,
    args: Any,
    idempotency_key: str,
    *,
    decided_at_secs: int = 1763730000,
    decided_at_nanos: int = 0,
) -> dict[str, Any]:
    """Signs an NGC `ApprovalProof` using the `gap-approval-v1` domain separator."""
    if not (approval_id and decided_by and operation and idempotency_key):
        raise ValueError("approval_id, decided_by, operation, and idempotency_key must be non-empty")
    args_hash = canonical_args_hash(operation, args)
    msg = _approval_proof_signing_bytes(
        approval_id,
        decided_by,
        decided_at_secs,
        decided_at_nanos,
        operation,
        args_hash,
        idempotency_key,
    )
    priv = Ed25519PrivateKey.from_private_bytes(privkey_bytes)
    sig = priv.sign(msg)
    return {
        "approval_id": approval_id,
        "decided_by": decided_by,
        "decided_at": _format_rfc3339_utc(decided_at_secs, decided_at_nanos),
        "signature": base64url_encode(sig),
    }


def verify_approval_proof(
    proof: dict[str, Any],
    pubkey_bytes: bytes,
    expected_operation: str,
    expected_args: Any,
    expected_idempotency_key: str,
) -> bool:
    """Verifies an `ApprovalProof` against `(operation, args, idempotency_key)`."""
    if not isinstance(proof, dict):
        return False
    approval_id = proof.get("approvalId") if "approvalId" in proof else proof.get("approval_id")
    decided_by = proof.get("decidedBy") if "decidedBy" in proof else proof.get("decided_by")
    decided_at = proof.get("decidedAt") if "decidedAt" in proof else proof.get("decided_at")
    sig_b64 = proof.get("signature")
    if not (
        isinstance(approval_id, str)
        and approval_id
        and isinstance(decided_by, str)
        and decided_by
        and decided_at is not None
        and isinstance(sig_b64, str)
    ):
        return False

    try:
        secs, nanos = _parse_decided_at(decided_at)
        sig = base64url_decode(sig_b64)
        if len(sig) != 64:
            return False
        args_hash = canonical_args_hash(expected_operation, expected_args)
        msg = _approval_proof_signing_bytes(
            approval_id,
            decided_by,
            secs,
            nanos,
            expected_operation,
            args_hash,
            expected_idempotency_key,
        )
        pub = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
        pub.verify(sig, msg)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
