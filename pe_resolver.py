"""Version-independent PE function auto-resolver using .pdata and xrefs."""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Dict, List, Optional, Tuple

import pefile


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


class PEAutoResolver:
    """Resolve x64 PE function entry RVAs via string/pattern xrefs + .pdata."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.pe = pefile.PE(path)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        self.pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            ]
        )
        self._funcs: List[Tuple[int, int, int]] = []
        if hasattr(self.pe, "DIRECTORY_ENTRY_EXCEPTION"):
            for entry in self.pe.DIRECTORY_ENTRY_EXCEPTION:
                self._funcs.append(
                    (
                        entry.struct.BeginAddress,
                        entry.struct.EndAddress,
                        entry.struct.UnwindData,
                    )
                )
        self._text_sec = next(
            s for s in self.pe.sections if s.Name.startswith(b".text")
        )
        self._text_rva = self._text_sec.VirtualAddress
        self._text_bytes = self._text_sec.get_data()

    def close(self) -> None:
        pe = getattr(self, "pe", None)
        if pe is not None:
            pe.close()
            self.pe = None

    def __enter__(self) -> "PEAutoResolver":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _unwind_root(self, begin: int, unwind_rva: int) -> int:
        seen = set()
        cur_begin = begin
        cur_unwind = unwind_rva
        while cur_unwind and cur_begin not in seen:
            seen.add(cur_begin)
            try:
                ver_flags, _prolog, cnt, _frame = struct.unpack_from(
                    "<BBBB", self.pe.get_data(cur_unwind, 4)
                )
            except Exception:
                break
            flags = ver_flags >> 3
            if (flags & 0x04) == 0:
                break
            chain_off = cur_unwind + 4 + ((cnt + 1) & ~1) * 2
            try:
                pb, _pe, pu = struct.unpack_from("<III", self.pe.get_data(chain_off, 12))
            except Exception:
                break
            cur_begin = pb
            cur_unwind = pu
        return cur_begin

    def containing_func_rva(self, rva: int) -> Optional[int]:
        for begin, end, unwind_rva in self._funcs:
            if begin <= rva < end:
                return self._unwind_root(begin, unwind_rva)
        return None

    def find_string_rvas(self, needle: bytes) -> List[int]:
        hits: List[int] = []
        for sec in self.pe.sections:
            if not (sec.Name.startswith(b".rdata") or sec.Name.startswith(b".data")):
                continue
            data = sec.get_data()
            pos = 0
            while True:
                idx = data.find(needle, pos)
                if idx == -1:
                    break
                hits.append(sec.VirtualAddress + idx)
                pos = idx + 1
        return hits

    def find_rip_xref_funcs(self, target_rvas: List[int]) -> List[int]:
        target_set = set(target_rvas)
        funcs: List[int] = []
        t_bytes = self._text_bytes
        t_rva = self._text_rva
        for i in range(1, len(t_bytes) - 4):
            if (t_bytes[i - 1] & 0xC7) != 0x05:
                continue
            disp = struct.unpack_from("<i", t_bytes, i)[0]
            tgt_rva = t_rva + i + 4 + disp
            if tgt_rva in target_set:
                fn = self.containing_func_rva(t_rva + i - 1)
                if fn is not None and fn not in funcs:
                    funcs.append(fn)
        return funcs

    def find_bytes_funcs(self, pattern: bytes) -> List[int]:
        funcs: List[int] = []
        pos = 0
        while True:
            idx = self._text_bytes.find(pattern, pos)
            if idx == -1:
                break
            fn = self.containing_func_rva(self._text_rva + idx)
            if fn is not None and fn not in funcs:
                funcs.append(fn)
            pos = idx + 1
        return funcs

    def find_iat_rva(self, dll_name: str, func_name: str) -> Optional[int]:
        if not hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            return None
        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            if entry.dll.decode("ascii", "ignore").lower() == dll_name.lower():
                for imp in entry.imports:
                    if imp.name and imp.name.decode("ascii", "ignore") == func_name:
                        return imp.address - self.image_base
        return None


def resolve_horizon_dll(dll_path: str) -> Dict[str, Optional[int]]:
    with PEAutoResolver(dll_path) as r:
        def by_str(s: str, utf16: bool = False) -> Optional[int]:
            enc = s.encode("utf-16le") if utf16 else s.encode("ascii")
            rvas = r.find_string_rvas(enc)
            funcs = r.find_rip_xref_funcs(rvas)
            return funcs[0] if funcs else None

        fatal_funcs = r.find_bytes_funcs(b"\x81\xcb\x00\x00\x5e\xe0")

        return {
            "fatal_violation": fatal_funcs[0] if fatal_funcs else None,
            "security_init": by_str("Eden Eternal - maquina virtual no permitida", utf16=True),
            "security_watchdog": by_str("timeGetTime", utf16=False),
            "vfs_init": by_str("No se pudo autenticar gamedata.vfs", utf16=True),
            "epk1_decrypt": by_str("invalid block size or DEFLATE stream", utf16=False),
            "hkdf_epk1": by_str("eternal-launcher/epk1/object-key", utf16=False),
            "vfs_open": by_str("invalid index JSON", utf16=False),
        }


def resolve_launcher_exe(exe_path: str) -> Dict[str, Optional[int]]:
    with PEAutoResolver(exe_path) as r:
        iat_rva = r.find_iat_rva("KERNEL32.dll", "CheckRemoteDebuggerPresent")
        funcs = r.find_rip_xref_funcs([iat_rva]) if iat_rva else []

        diff_plan_check_rva: Optional[int] = None
        install_check_rva: Optional[int] = None
        play_off_rvas = r.find_string_rvas(b"play-offline")
        incomp_rvas = r.find_string_rvas(b"instalacion incompleta")
        if play_off_rvas and incomp_rvas:
            t_bytes = r._text_bytes
            t_rva = r._text_rva

            def find_lea_pos(str_rvas: List[int], min_idx: int = 0) -> Optional[int]:
                s_set = set(str_rvas)
                for i in range(max(1, min_idx), len(t_bytes) - 4):
                    if (t_bytes[i - 1] & 0xC7) == 0x05:
                        disp = struct.unpack_from("<i", t_bytes, i)[0]
                        if (t_rva + i + 4 + disp) in s_set:
                            return i
                return None

            p_start = find_lea_pos(play_off_rvas, 0)
            p_end = find_lea_pos(incomp_rvas, p_start + 1) if p_start is not None else None
            if p_start is not None and p_end is not None and p_start < p_end:
                calls_before_incomp: List[int] = []
                for i in range(p_start, p_end):
                    if t_bytes[i] == 0xE8 and i + 7 < p_end:
                        if t_bytes[i + 5 : i + 7] == b"\x84\xc0" and (
                            t_bytes[i + 7] == 0x74 or t_bytes[i + 7 : i + 9] == b"\x0f\x84"
                        ):
                            rel = struct.unpack_from("<i", t_bytes, i + 1)[0]
                            calls_before_incomp.append(t_rva + i + 5 + rel)
                if len(calls_before_incomp) >= 1:
                    diff_plan_check_rva = calls_before_incomp[0]
                if len(calls_before_incomp) >= 2:
                    install_check_rva = calls_before_incomp[1]

        cb_rvas = r.find_string_rvas(b"checking_before_play")
        cb_funcs = r.find_rip_xref_funcs(cb_rvas) if cb_rvas else []
        checking_before_play_rva = cb_funcs[0] if cb_funcs else None

        ur_rvas = r.find_string_rvas(b"update_restart_required")
        ur_funcs = r.find_rip_xref_funcs(ur_rvas) if ur_rvas else []
        update_restart_rva = ur_funcs[0] if ur_funcs else None

        ui_rvas = r.find_string_rvas(b"play_check_ready")
        ui_funcs = r.find_rip_xref_funcs(ui_rvas) if ui_rvas else []
        ui_cmd_dispatch_rva = ui_funcs[0] if ui_funcs else None

        restart_flag_off: Optional[int] = None
        if checking_before_play_rva is not None and r.pe is not None:
            fn_head = r.pe.get_data(checking_before_play_rva, 64)
            idx = fn_head.find(b"\x80\xb9")
            if idx != -1 and idx + 7 <= len(fn_head) and fn_head[idx + 6] == 0:
                restart_flag_off = struct.unpack_from("<I", fn_head, idx + 2)[0]

        return {
            "antidebug_check": funcs[0] if funcs else None,
            "diff_plan_check": diff_plan_check_rva,
            "install_complete_check": install_check_rva,
            "checking_before_play": checking_before_play_rva,
            "update_restart_required": update_restart_rva,
            "ui_command_dispatch": ui_cmd_dispatch_rva,
            "restart_required_offset": restart_flag_off,
        }


def resolve_horizon_exe(exe_path: str) -> Dict[str, object]:
    pe = pefile.PE(exe_path, fast_load=True)
    try:
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_bytes = pe.get_data(ep_rva, 8)
    finally:
        pe.close()
    return {
        "entry_rva": ep_rva,
        "entry_bytes_hex": ep_bytes.hex(),
    }


def resolve_all(game_dir: str) -> Dict[str, object]:
    launcher_path = os.path.join(game_dir, "Launcher.exe")
    horizon_exe_path = os.path.join(game_dir, "Horizon.exe")
    horizon_dll_path = os.path.join(game_dir, "Horizon.dll")

    return {
        "Launcher.exe": {
            "sha256": sha256_file(launcher_path),
            "rvas": resolve_launcher_exe(launcher_path),
        },
        "Horizon.exe": {
            "sha256": sha256_file(horizon_exe_path),
            "info": resolve_horizon_exe(horizon_exe_path),
        },
        "Horizon.dll": {
            "sha256": sha256_file(horizon_dll_path),
            "rvas": resolve_horizon_dll(horizon_dll_path),
        },
    }


if __name__ == "__main__":
    import json
    import sys

    gdir = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("HORIZON_GAME_DIR", "")
    if not gdir or not os.path.isdir(gdir):
        print(
            "Usage: python pe_resolver.py <game_dir> (or set HORIZON_GAME_DIR)",
            file=sys.stderr,
        )
        sys.exit(2)
    res = resolve_all(gdir)
    for mod in ("Launcher.exe", "Horizon.dll"):
        res[mod]["rvas"] = {
            k: (f"0x{v:x}" if v is not None else None)
            for k, v in res[mod]["rvas"].items()
        }
    res["Horizon.exe"]["info"]["entry_rva"] = f"0x{res['Horizon.exe']['info']['entry_rva']:x}"
    print(json.dumps(res, indent=2))
