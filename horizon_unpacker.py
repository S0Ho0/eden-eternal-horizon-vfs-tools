"""Standalone unpacker and inspector for Eden Eternal: Horizon EVF1/EPK1/EVFT VFS."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import fnmatch
import hashlib
import hmac
import json
import os
import posixpath
import struct
import sys
import threading
import zlib
from typing import Any, Dict, List, Optional, Tuple

try:
    from Crypto.Cipher import AES as _PyCryptoAES
except ImportError:
    _PyCryptoAES = None

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
except ImportError:
    _CryptoAESGCM = None


EPK1_HKDF_INFO = b"eternal-launcher/epk1/object-key"
EVF1_HEADER_SIZE = 32
EVFT_FOOTER_SIZE = 64
EPK1_HEADER_SIZE = 36


@dataclass
class EvfContainerInfo:
    file_size: int
    header_version: int
    header_flags: int
    generation: int
    footer_version: int
    footer_flags: int
    index_offset: int
    index_size: int
    index_generation: int
    index_sha256_expected: bytes
    index_sha256_actual: bytes

    @property
    def index_sha256_valid(self) -> bool:
        return self.index_sha256_expected == self.index_sha256_actual


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes) -> bytes:
    if _PyCryptoAES is not None:
        cipher = _PyCryptoAES.new(key, _PyCryptoAES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)
    if _CryptoAESGCM is not None:
        return _CryptoAESGCM(key).decrypt(nonce, ct + tag, aad)
    raise RuntimeError("Install pycryptodome or cryptography to decrypt AES-GCM.")


def derive_epk1_object_key(master_key: bytes, salt: bytes) -> bytes:
    """HKDF-SHA256 matching Horizon.dll @ 0x180053ae0."""
    if len(master_key) != 32:
        raise ValueError(f"Expected 32-byte master_key, got {len(master_key)} bytes")
    if len(salt) != 16:
        raise ValueError(f"Expected 16-byte EPK1 salt, got {len(salt)} bytes")
    prk = hmac.new(salt, master_key, hashlib.sha256).digest()
    okm = hmac.new(prk, EPK1_HKDF_INFO + b"\x01", hashlib.sha256).digest()
    return okm


def decrypt_epk1(blob: bytes, master_key: bytes) -> bytes:
    """Decrypt and decompress an EPK1 object."""
    if len(blob) < EPK1_HEADER_SIZE:
        raise ValueError(f"EPK1 blob too short: {len(blob)} bytes")
    header = blob[:EPK1_HEADER_SIZE]
    magic, version, flags, block_size, plaintext_size = struct.unpack_from(
        "<4sHHIQ", header, 0
    )
    salt = header[20:36]
    if magic != b"EPK1":
        raise ValueError(f"Invalid EPK1 magic: {magic!r}")
    if version != 1 or flags != 0:
        raise ValueError(f"Unsupported EPK1 version/flags: v={version} f={flags}")
    if not (0x1000 <= block_size <= 0x1000000):
        raise ValueError(f"Invalid EPK1 block_size: {block_size}")

    aes_key = derive_epk1_object_key(master_key, salt)
    num_blocks = 1 if plaintext_size == 0 else (plaintext_size + block_size - 1) // block_size

    out = bytearray()
    pos = EPK1_HEADER_SIZE
    for blk_idx in range(num_blocks):
        if pos + 4 > len(blob):
            raise ValueError(f"Truncated EPK1 block header at block {blk_idx}")
        raw_len = struct.unpack_from("<I", blob, pos)[0]
        pos += 4
        is_compressed = (raw_len >> 31) & 1
        ct_len = raw_len & 0x7FFFFFFF
        if ct_len > block_size + 0x400:
            raise ValueError(f"Invalid EPK1 block length {ct_len} at block {blk_idx}")
        if pos + ct_len + 16 > len(blob):
            raise ValueError(f"Truncated EPK1 block payload/tag at block {blk_idx}")
        ct = blob[pos : pos + ct_len]
        pos += ct_len
        tag = blob[pos : pos + 16]
        pos += 16

        is_final = 1 if blk_idx == num_blocks - 1 else 0
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", blk_idx)
        aad = header + struct.pack("<Q", blk_idx) + bytes([is_final])
        pt = _aes_gcm_decrypt(aes_key, nonce, ct, tag, aad)
        if is_compressed:
            pt = zlib.decompress(pt, -15)

        remaining = plaintext_size - len(out)
        expected_blk_pt = min(block_size, remaining)
        if len(pt) != expected_blk_pt:
            raise ValueError(
                f"Block {blk_idx} plaintext size mismatch: got {len(pt)}, expected {expected_blk_pt}"
            )
        out.extend(pt)

    if pos != len(blob):
        raise ValueError(f"Trailing bytes after EPK1 blocks: {len(blob) - pos}")
    if len(out) != plaintext_size:
        raise ValueError(f"EPK1 size mismatch: got {len(out)}, expected {plaintext_size}")
    return bytes(out)


def inspect_evf1(vfs_path: str, verify_index_hash: bool = True) -> EvfContainerInfo:
    """Validate EVF1 header and EVFT footer without requiring the master key."""
    file_size = os.path.getsize(vfs_path)
    if file_size < EVF1_HEADER_SIZE + EVFT_FOOTER_SIZE:
        raise ValueError(f"VFS container too short: {file_size} bytes")

    with open(vfs_path, "rb") as f:
        hdr = f.read(EVF1_HEADER_SIZE)
        h_magic, h_ver, h_flags, generation = struct.unpack_from("<4sHHQ", hdr, 0)
        if h_magic != b"EVF1" or h_ver != 1 or h_flags != 0 or hdr[16:32] != b"\x00" * 16:
            raise ValueError(f"Invalid EVF1 header: {hdr.hex()}")

        f.seek(file_size - EVFT_FOOTER_SIZE)
        ftr = f.read(EVFT_FOOTER_SIZE)
        f_magic, f_ver, f_flags, idx_off, idx_size, idx_gen = struct.unpack_from(
            "<4sHHQQQ", ftr, 0
        )
        idx_sha_expected = ftr[32:64]
        if f_magic != b"EVFT" or f_ver != 1 or f_flags != 0:
            raise ValueError(f"Invalid EVFT footer: {ftr[:32].hex()}")
        if idx_off < EVF1_HEADER_SIZE or idx_off > file_size - EVFT_FOOTER_SIZE:
            raise ValueError(f"Invalid EVFT index offset: {idx_off}")
        if idx_size != (file_size - EVFT_FOOTER_SIZE) - idx_off:
            raise ValueError(
                f"EVFT index size mismatch: {idx_size} vs {(file_size - EVFT_FOOTER_SIZE) - idx_off}"
            )
        if idx_gen < generation:
            raise ValueError(f"EVFT generation {idx_gen} < header generation {generation}")

        idx_sha_actual = b""
        if verify_index_hash:
            f.seek(idx_off)
            h = hashlib.sha256()
            rem = idx_size
            while rem > 0:
                chunk = f.read(min(1024 * 1024, rem))
                if not chunk:
                    break
                h.update(chunk)
                rem -= len(chunk)
            idx_sha_actual = h.digest()

    return EvfContainerInfo(
        file_size=file_size,
        header_version=h_ver,
        header_flags=h_flags,
        generation=generation,
        footer_version=f_ver,
        footer_flags=f_flags,
        index_offset=idx_off,
        index_size=idx_size,
        index_generation=idx_gen,
        index_sha256_expected=idx_sha_expected,
        index_sha256_actual=idx_sha_actual,
    )


def load_master_key(key_arg: str) -> bytes:
    """Load 32-byte master key from 64-char hex string or JSON key file."""
    if os.path.isfile(key_arg):
        with open(key_arg, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if raw.startswith("{"):
            obj = json.loads(raw)
            for field in ("master_key_hex", "master_key", "key"):
                if field in obj:
                    raw = str(obj[field]).strip()
                    break
        key_hex = raw
    else:
        if key_arg.lower().endswith(".json") or os.sep in key_arg or "/" in key_arg:
            raise FileNotFoundError(
                f"Key file not found: {key_arg} (run horizon_key_dumper.py first)"
            )
        key_hex = key_arg.strip()

    if key_hex.startswith("0x"):
        key_hex = key_hex[2:]
    key = bytes.fromhex(key_hex)
    if len(key) != 32:
        raise ValueError(f"Master key must be 32 bytes (64 hex chars), got {len(key)} bytes")
    return key


def read_vfs_index(vfs_path: str, master_key: bytes) -> Tuple[EvfContainerInfo, Dict[str, Any]]:
    info = inspect_evf1(vfs_path, verify_index_hash=True)
    if not info.index_sha256_valid:
        raise ValueError(
            f"EVFT index SHA-256 mismatch: expected={info.index_sha256_expected.hex()} "
            f"actual={info.index_sha256_actual.hex()}"
        )
    with open(vfs_path, "rb") as f:
        f.seek(info.index_offset)
        idx_epk1 = f.read(info.index_size)
    idx_raw = decrypt_epk1(idx_epk1, master_key)
    index_doc = json.loads(idx_raw.decode("utf-8"))
    if "entries" not in index_doc or not isinstance(index_doc["entries"], list):
        raise ValueError("Invalid VFS index JSON: missing 'entries' array")
    return info, index_doc


def _safe_rel_path(logical_path: str) -> str:
    norm = logical_path.replace("\\", "/").lstrip("/")
    norm = posixpath.normpath(norm)
    if norm in ("", ".", "..") or norm.startswith("../") or ":" in norm:
        raise ValueError(f"Unsafe logical VFS path: {logical_path!r}")
    return norm


def _match_filter(path: str, pattern: Optional[str]) -> bool:
    if not pattern:
        return True
    p = path.replace("\\", "/").lstrip("/").lower()
    pat = pattern.replace("\\", "/").lstrip("/").lower()
    return fnmatch.fnmatch(p, pat)


def unpack_vfs(
    vfs_path: str,
    master_key: bytes,
    out_dir: str,
    pattern: Optional[str] = None,
    workers: int = 8,
    verify: bool = False,
    dump_index_path: Optional[str] = None,
) -> Dict[str, Any]:
    info, index_doc = read_vfs_index(vfs_path, master_key)
    if dump_index_path:
        os.makedirs(os.path.dirname(os.path.abspath(dump_index_path)), exist_ok=True)
        with open(dump_index_path, "w", encoding="utf-8") as f:
            json.dump(index_doc, f, indent=2)

    entries = [e for e in index_doc["entries"] if _match_filter(e["path"], pattern)]
    os.makedirs(out_dir, exist_ok=True)

    tls = threading.local()

    def get_fh():
        fh = getattr(tls, "fh", None)
        if fh is None:
            fh = open(vfs_path, "rb")
            tls.fh = fh
        return fh

    def extract_one(entry: Dict[str, Any]) -> Tuple[str, int]:
        rel = _safe_rel_path(entry["path"])
        offset = int(entry["offset"])
        stored_size = int(entry["stored_size"])
        expected_size = int(entry["size"])
        expected_obj_hex = str(entry.get("object", "")).lower()
        expected_pt_hex = str(entry.get("sha256", "")).lower()

        fh = get_fh()
        fh.seek(offset)
        blob = fh.read(stored_size)
        if len(blob) != stored_size:
            raise ValueError(f"{rel}: short read ({len(blob)} != {stored_size})")

        if verify and expected_obj_hex:
            actual_obj = hashlib.sha256(blob).hexdigest()
            if actual_obj != expected_obj_hex and actual_obj != expected_pt_hex:
                pass

        pt = decrypt_epk1(blob, master_key)
        if len(pt) != expected_size:
            raise ValueError(f"{rel}: size mismatch ({len(pt)} != {expected_size})")
        if verify:
            actual_pt = hashlib.sha256(pt).hexdigest()
            if expected_pt_hex and actual_pt != expected_pt_hex:
                raise ValueError(f"{rel}: sha256 mismatch ({actual_pt} != {expected_pt_hex})")

        dest = os.path.join(out_dir, *rel.split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as out_f:
            out_f.write(pt)
        return rel, len(pt)

    extracted = 0
    total_bytes = 0
    errors: List[str] = []

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(extract_one, e): e["path"] for e in entries}
        for idx, fut in enumerate(as_completed(futures), 1):
            p = futures[fut]
            try:
                _rel, sz = fut.result()
                extracted += 1
                total_bytes += sz
                if idx % 2000 == 0 or idx == len(entries):
                    print(
                        f"[{idx}/{len(entries)}] extracted={extracted} "
                        f"bytes={total_bytes / (1024*1024):.1f} MB",
                        flush=True,
                    )
            except Exception as exc:
                errors.append(f"{p}: {exc}")

    return {
        "schema": index_doc.get("schema"),
        "generation": index_doc.get("generation"),
        "total_index_entries": len(index_doc["entries"]),
        "matched_entries": len(entries),
        "extracted": extracted,
        "total_bytes": total_bytes,
        "errors": errors,
        "container_index_sha256": info.index_sha256_actual.hex(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Eden Eternal: Horizon EVF1/EPK1/EVFT VFS Unpacker"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_insp = sub.add_parser("inspect", help="Inspect EVF1/EVFT container without key")
    p_insp.add_argument("vfs", help="Path to gamedata.vfs")
    p_insp.add_argument("--no-hash", action="store_true", help="Skip 7.8MB index SHA-256")

    p_list = sub.add_parser("list", help="Decrypt index and list VFS entries")
    p_list.add_argument("vfs", help="Path to gamedata.vfs")
    p_list.add_argument("--key", required=True, help="64-char hex key or key JSON path")
    p_list.add_argument("--filter", default=None, help="Glob filter (e.g. data/**)")
    p_list.add_argument("--limit", type=int, default=50, help="Max paths to print (0=all)")
    p_list.add_argument("--dump-index", default=None, help="Save decrypted JSON index")

    p_unp = sub.add_parser("unpack", help="Decrypt and extract files from VFS")
    p_unp.add_argument("vfs", help="Path to gamedata.vfs")
    p_unp.add_argument("--key", required=True, help="64-char hex key or key JSON path")
    p_unp.add_argument("--out", required=True, help="Output directory")
    p_unp.add_argument("--filter", default=None, help="Glob filter (e.g. data/**)")
    p_unp.add_argument("--workers", type=int, default=8, help="Parallel worker threads")
    p_unp.add_argument("--verify", action="store_true", help="Verify SHA-256 of extracted files")
    p_unp.add_argument("--dump-index", default=None, help="Save decrypted JSON index")

    args = parser.parse_args(argv)

    if args.cmd == "inspect":
        info = inspect_evf1(args.vfs, verify_index_hash=not args.no_hash)
        print(
            json.dumps(
                {
                    "file_size": info.file_size,
                    "header_version": info.header_version,
                    "generation": info.generation,
                    "footer_version": info.footer_version,
                    "index_offset": f"0x{info.index_offset:x}",
                    "index_size": info.index_size,
                    "index_generation": info.index_generation,
                    "index_sha256_expected": info.index_sha256_expected.hex(),
                    "index_sha256_actual": info.index_sha256_actual.hex(),
                    "index_sha256_valid": info.index_sha256_valid,
                },
                indent=2,
            )
        )
        return 0 if (args.no_hash or info.index_sha256_valid) else 1

    key = load_master_key(args.key)
    if args.cmd == "list":
        _info, doc = read_vfs_index(args.vfs, key)
        if args.dump_index:
            with open(args.dump_index, "w", encoding="utf-8") as f:
                json.dump(doc, f, indent=2)
        entries = [e for e in doc["entries"] if _match_filter(e["path"], args.filter)]
        tot = sum(int(e["size"]) for e in entries)
        print(
            f"schema={doc.get('schema')} generation={doc.get('generation')} "
            f"matched={len(entries)}/{len(doc['entries'])} total_uncompressed={tot} bytes"
        )
        show = entries if args.limit == 0 else entries[: args.limit]
        for e in show:
            print(f"  {e['size']:>10}  {e['path']}")
        if args.limit and len(entries) > args.limit:
            print(f"  ... ({len(entries) - args.limit} more)")
        return 0

    if args.cmd == "unpack":
        summary = unpack_vfs(
            args.vfs,
            key,
            args.out,
            pattern=args.filter,
            workers=args.workers,
            verify=args.verify,
            dump_index_path=args.dump_index,
        )
        print(json.dumps(summary, indent=2))
        return 0 if not summary["errors"] else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
