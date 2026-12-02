"""Verification tests for pe_resolver and horizon_unpacker."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import tempfile
import zlib

from Crypto.Cipher import AES

from horizon_key_dumper import (
    _get_remote_image_base,
    _get_thread_rip,
    _read_remote,
    _write_remote,
    kernel32,
)
from horizon_unpacker import (
    EPK1_HKDF_INFO,
    decrypt_epk1,
    derive_epk1_object_key,
    inspect_evf1,
    unpack_vfs,
)
from pe_resolver import resolve_all


GAME_DIR = os.environ.get("HORIZON_GAME_DIR", "")


def _build_epk1(plaintext: bytes, master_key: bytes, salt: bytes, block_size: int = 0x1000, compress: bool = True) -> bytes:
    header = struct.pack("<4sHHIQ", b"EPK1", 1, 0, block_size, len(plaintext)) + salt
    assert len(header) == 36
    aes_key = derive_epk1_object_key(master_key, salt)

    out = bytearray(header)
    if len(plaintext) == 0:
        blocks = [b""]
    else:
        blocks = [plaintext[i : i + block_size] for i in range(0, len(plaintext), block_size)]

    for idx, blk in enumerate(blocks):
        if compress:
            comp = zlib.compressobj(level=6, wbits=-15)
            payload = comp.compress(blk) + comp.flush()
            flag = 1
        else:
            payload = blk
            flag = 0
        is_final = 1 if idx == len(blocks) - 1 else 0
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", idx)
        aad = header + struct.pack("<Q", idx) + bytes([is_final])
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(payload)
        raw_len = (flag << 31) | len(ct)
        out.extend(struct.pack("<I", raw_len))
        out.extend(ct)
        out.extend(tag)
    return bytes(out)


def test_synthetic_evf1_roundtrip() -> None:
    master_key = bytes(range(32))
    files = {
        "data/db/item.ini": b"id=1\nname=Horizon Sword\n" * 200,
        "ui/empty.txt": b"",
        "textures/big.bin": os.urandom(0x2500),
        "textures/compressed_multi.bin": (b"HORIZON_ASSET_BLOCK_" * 600),
    }

    with tempfile.TemporaryDirectory() as tmp:
        vfs_path = os.path.join(tmp, "test.vfs")
        out_dir = os.path.join(tmp, "out")

        buf = bytearray()
        buf.extend(struct.pack("<4sHHQ16s", b"EVF1", 1, 0, 2, b"\x00" * 16))
        entries = []
        for idx, (path, pt) in enumerate(files.items()):
            salt = bytes([(idx * 17 + j) & 0xFF for j in range(16)])
            epk1 = _build_epk1(pt, master_key, salt, block_size=0x1000, compress=(idx != 2))
            off = len(buf)
            buf.extend(epk1)
            entries.append(
                {
                    "path": path,
                    "object": hashlib.sha256(epk1).hexdigest(),
                    "sha256": hashlib.sha256(pt).hexdigest(),
                    "offset": off,
                    "stored_size": len(epk1),
                    "size": len(pt),
                }
            )

        index_doc = {"schema": 1, "generation": 68, "entries": entries}
        index_bytes = json.dumps(index_doc).encode("utf-8")
        index_epk1 = _build_epk1(index_bytes, master_key, b"\xAA" * 16, block_size=0x1000, compress=True)
        idx_off = len(buf)
        buf.extend(index_epk1)
        idx_sha = hashlib.sha256(index_epk1).digest()
        buf.extend(struct.pack("<4sHHQQQ", b"EVFT", 1, 0, idx_off, len(index_epk1), 68) + idx_sha)

        with open(vfs_path, "wb") as f:
            f.write(buf)

        summary = unpack_vfs(vfs_path, master_key, out_dir, workers=2, verify=True)
        assert summary["extracted"] == 4, summary
        assert not summary["errors"], summary["errors"]
        for path, expected_pt in files.items():
            got = open(os.path.join(out_dir, *path.split("/")), "rb").read()
            assert got == expected_pt, f"Mismatch on {path}"
    print("[PASS] test_synthetic_evf1_roundtrip")


def test_real_binaries_and_vfs_header() -> None:
    if not GAME_DIR or not os.path.isdir(GAME_DIR):
        print("[SKIP] Game dir not present (set HORIZON_GAME_DIR to enable)")
        return
    res = resolve_all(GAME_DIR)
    assert res["Launcher.exe"]["rvas"]["antidebug_check"] is not None, res
    assert res["Launcher.exe"]["rvas"]["diff_plan_check"] is not None, res
    assert res["Launcher.exe"]["rvas"]["install_complete_check"] is not None, res
    assert res["Launcher.exe"]["rvas"]["checking_before_play"] is not None, res
    assert res["Launcher.exe"]["rvas"]["update_restart_required"] is not None, res
    assert res["Launcher.exe"]["rvas"]["ui_command_dispatch"] is not None, res
    assert res["Launcher.exe"]["rvas"]["restart_required_offset"] is not None, res
    h_rvas = res["Horizon.dll"]["rvas"]
    for key in (
        "fatal_violation",
        "security_init",
        "security_watchdog",
        "vfs_init",
        "epk1_decrypt",
        "hkdf_epk1",
        "vfs_open",
    ):
        assert isinstance(h_rvas.get(key), int) and h_rvas[key] > 0, h_rvas
    print("[PASS] test_real_pe_resolver")

    info = inspect_evf1(os.path.join(GAME_DIR, "gamedata.vfs"), verify_index_hash=True)
    assert info.index_sha256_valid, "EVFT SHA-256 invalid"
    assert info.generation >= 1
    assert info.index_generation >= 1
    assert info.index_offset > 32
    assert info.index_size > 0
    print("[PASS] test_real_gamedata_evf1_evft")


def test_suspended_parking_and_frida_attach() -> None:
    import ctypes
    import sys
    import time
    import frida
    import pefile

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32),
            ("lpReserved", ctypes.c_wchar_p),
            ("lpDesktop", ctypes.c_wchar_p),
            ("lpTitle", ctypes.c_wchar_p),
            ("dwX", ctypes.c_uint32),
            ("dwY", ctypes.c_uint32),
            ("dwXSize", ctypes.c_uint32),
            ("dwYSize", ctypes.c_uint32),
            ("dwXCountChars", ctypes.c_uint32),
            ("dwYCountChars", ctypes.c_uint32),
            ("dwFillAttribute", ctypes.c_uint32),
            ("dwFlags", ctypes.c_uint32),
            ("wShowWindow", ctypes.c_uint16),
            ("cbReserved2", ctypes.c_uint16),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", ctypes.c_void_p),
            ("hStdOutput", ctypes.c_void_p),
            ("hStdError", ctypes.c_void_p),
        ]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", ctypes.c_void_p),
            ("hThread", ctypes.c_void_p),
            ("dwProcessId", ctypes.c_uint32),
            ("dwThreadId", ctypes.c_uint32),
        ]

    target = sys.executable
    _tpe = pefile.PE(target, fast_load=True)
    try:
        ep_rva = _tpe.OPTIONAL_HEADER.AddressOfEntryPoint
    finally:
        _tpe.close()
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    cmd = ctypes.create_unicode_buffer(f'"{target}" -c "import time; time.sleep(0.1)"')
    ok = ctypes.windll.kernel32.CreateProcessW(
        None, cmd, None, None, False, 0x4, None, None, ctypes.byref(si), ctypes.byref(pi)
    )
    assert ok, ctypes.WinError()

    try:
        img_base = _get_remote_image_base(pi.hProcess)
        entry_va = img_base + ep_rva
        orig_2b = _read_remote(pi.hProcess, entry_va, 2)
        _write_remote(pi.hProcess, entry_va, b"\xeb\xfe")
        kernel32.ResumeThread(pi.hThread)

        rip = 0
        for _ in range(200):
            rip = _get_thread_rip(pi.hThread)
            if rip == entry_va:
                break
            time.sleep(0.01)
        assert rip == entry_va, f"rip={hex(rip)} != {hex(entry_va)}"

        sess = frida.attach(pi.dwProcessId)
        sc = sess.create_script("send(Process.mainModule.base.toString());")
        msgs = []
        sc.on("message", lambda m, _d: msgs.append(m))
        sc.load()
        assert msgs and msgs[0]["type"] == "send", msgs
        assert int(msgs[0]["payload"], 16) == img_base

        kernel32.SuspendThread(pi.hThread)
        _write_remote(pi.hProcess, entry_va, orig_2b)
        kernel32.ResumeThread(pi.hThread)

        ctypes.windll.kernel32.WaitForSingleObject(pi.hProcess, 5000)
        ec = ctypes.c_uint32(0)
        ctypes.windll.kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
        assert ec.value == 0, f"exit code={ec.value}"
    finally:
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)
    print("[PASS] test_suspended_parking_and_frida_attach")


if __name__ == "__main__":
    test_synthetic_evf1_roundtrip()
    test_real_binaries_and_vfs_header()
    test_suspended_parking_and_frida_attach()
