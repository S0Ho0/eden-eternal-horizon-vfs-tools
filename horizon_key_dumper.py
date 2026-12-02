"""Runtime VFS key-dumper and anti-tamper bypass for Eden Eternal: Horizon.

Launches Launcher.exe under Frida (as python.exe, outside the launcher's process
blocklist), intercepts Horizon.exe creation in CREATE_SUSPENDED state, parks the
entry point cleanly across Windows loader initialization, neutralizes Horizon.dll
anti-tamper checks before they initialize, and captures the 32-byte EVF1/EPK1
master key from memory.

Note: Launcher.exe and Horizon.exe embed requireAdministrator in their PE manifests,
so this script must run from an Administrator terminal (or with --elevate).
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import json
import os
import sys
import threading
import time
from typing import Any, Dict, Optional

import frida

from horizon_unpacker import read_vfs_index
from pe_resolver import resolve_all


PROCESS_ALL_ACCESS = 0x001F0FFF
THREAD_ALL_ACCESS = 0x001F03FF
PAGE_EXECUTE_READWRITE = 0x40
CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = CONTEXT_AMD64 | 0x00000001
CONTEXT_RIP_OFFSET = 0xF8
PEB_IMAGE_BASE_OFFSET = 0x10

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.LPVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.LPCVOID,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    ctypes.c_size_t,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.VirtualProtectEx.restype = wintypes.BOOL
kernel32.FlushInstructionCache.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    ctypes.c_size_t,
]
kernel32.FlushInstructionCache.restype = wintypes.BOOL
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
kernel32.GetThreadContext.restype = wintypes.BOOL
kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
kernel32.SuspendThread.restype = wintypes.DWORD
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD
ntdll.NtQueryInformationProcess.argtypes = [
    wintypes.HANDLE,
    wintypes.ULONG,
    wintypes.LPVOID,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQueryInformationProcess.restype = ctypes.c_long


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated() -> int:
    params = " ".join(f'"{a}"' if " " in a else a for a in sys.argv if a != "--elevate")
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, None, 1
    )
    if rc <= 32:
        raise RuntimeError(f"UAC elevation failed or cancelled (ShellExecute rc={rc})")
    return 0


def _read_remote(h_proc: int, addr: int, size: int) -> bytes:
    buf = (ctypes.c_ubyte * size)()
    n_read = ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(h_proc, ctypes.c_void_p(addr), buf, size, ctypes.byref(n_read)):
        raise ctypes.WinError(ctypes.get_last_error())
    return bytes(buf[: n_read.value])


def _write_remote(h_proc: int, addr: int, data: bytes) -> None:
    old_prot = wintypes.DWORD(0)
    if not kernel32.VirtualProtectEx(
        h_proc, ctypes.c_void_p(addr), len(data), PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    written = ctypes.c_size_t(0)
    buf = (ctypes.c_ubyte * len(data))(*data)
    if not kernel32.WriteProcessMemory(
        h_proc, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(written)
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel32.FlushInstructionCache(h_proc, ctypes.c_void_p(addr), len(data))
    tmp = wintypes.DWORD(0)
    kernel32.VirtualProtectEx(
        h_proc, ctypes.c_void_p(addr), len(data), old_prot.value, ctypes.byref(tmp)
    )


def _get_remote_image_base(h_proc: int) -> int:
    pbi = (ctypes.c_uint64 * 6)()
    ret_len = wintypes.ULONG(0)
    status = ntdll.NtQueryInformationProcess(
        h_proc, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
    )
    if status != 0:
        raise OSError(f"NtQueryInformationProcess failed: 0x{status & 0xffffffff:08x}")
    peb_addr = pbi[1]
    img_bytes = _read_remote(h_proc, peb_addr + PEB_IMAGE_BASE_OFFSET, 8)
    return int.from_bytes(img_bytes, "little")


def _get_thread_rip(h_thread: int) -> int:
    raw = (ctypes.c_ubyte * 1280)()
    base_addr = ctypes.addressof(raw)
    aligned = (base_addr + 15) & ~15
    ctypes.memmove(aligned + 0x30, ctypes.byref(ctypes.c_uint32(CONTEXT_CONTROL)), 4)
    if not kernel32.GetThreadContext(h_thread, ctypes.c_void_p(aligned)):
        raise ctypes.WinError(ctypes.get_last_error())
    rip = ctypes.c_uint64.from_address(aligned + CONTEXT_RIP_OFFSET).value
    return rip


def _build_launcher_js(
    antidebug_rva: int,
    install_check_rva: int = 0,
    diff_plan_check_rva: int = 0,
    check_before_play_rva: int = 0,
    update_restart_rva: int = 0,
    ui_cmd_dispatch_rva: int = 0,
    restart_flag_off: int = 0,
) -> str:
    return f"""
const mod = Process.mainModule;
const antidebugRva = 0x{antidebug_rva:x};
const installCheckRva = 0x{install_check_rva:x};
const diffPlanCheckRva = 0x{diff_plan_check_rva:x};
const checkBeforePlayRva = 0x{check_before_play_rva:x};
const updateRestartRva = 0x{update_restart_rva:x};
const uiCmdDispatchRva = 0x{ui_cmd_dispatch_rva:x};
const restartFlagOff = 0x{restart_flag_off:x};

function findExp(dll, name) {{
    try {{
        return Process.getModuleByName(dll).findExportByName(name);
    }} catch (e) {{
        return Module.findGlobalExportByName(name);
    }}
}}

if (antidebugRva > 0) {{
    Interceptor.attach(mod.base.add(antidebugRva), {{
        onEnter(args) {{ this.out = args[0]; }},
        onLeave() {{
            if (this.out && !this.out.isNull()) {{
                const code = this.out.readU32();
                if (code !== 0) {{
                    send({{ type: 'launcher_bypassed_check', code }});
                    this.out.writeU32(0);
                }}
            }}
        }}
    }});
}}

if (diffPlanCheckRva > 0) {{
    Interceptor.attach(mod.base.add(diffPlanCheckRva), {{
        onLeave(retval) {{
            if ((retval.toInt32() & 0xff) === 0) {{
                send({{ type: 'launcher_bypassed_diff_plan_check' }});
                retval.replace(ptr(1));
            }}
        }}
    }});
}}

if (installCheckRva > 0) {{
    Interceptor.attach(mod.base.add(installCheckRva), {{
        onLeave(retval) {{
            if ((retval.toInt32() & 0xff) === 0) {{
                send({{ type: 'launcher_bypassed_install_check' }});
                retval.replace(ptr(1));
            }}
        }}
    }});
}}

if (checkBeforePlayRva > 0) {{
    Interceptor.replace(
        mod.base.add(checkBeforePlayRva),
        new NativeCallback((selfPtr) => {{
            if (!selfPtr.isNull() && restartFlagOff > 0) {{
                selfPtr.add(restartFlagOff).writeU8(0);
            }}
            send({{ type: 'launcher_bypassed_play_update_check' }});
            return 1;
        }}, 'uint8', ['pointer'])
    );
}}

if (updateRestartRva > 0) {{
    Interceptor.replace(
        mod.base.add(updateRestartRva),
        new NativeCallback((selfPtr) => {{
            if (!selfPtr.isNull() && restartFlagOff > 0) {{
                selfPtr.add(restartFlagOff).writeU8(0);
            }}
            send({{ type: 'launcher_suppressed_update_restart' }});
        }}, 'void', ['pointer'])
    );
}}

if (uiCmdDispatchRva > 0 && restartFlagOff > 0) {{
    Interceptor.attach(mod.base.add(uiCmdDispatchRva), {{
        onEnter(args) {{
            if (!args[0].isNull()) {{
                const prev = args[0].add(restartFlagOff).readU8();
                if (prev !== 0) {{
                    args[0].add(restartFlagOff).writeU8(0);
                    send({{ type: 'launcher_cleared_restart_flag' }});
                }}
            }}
        }}
    }});
}}

const pIsDbg = findExp('kernel32.dll', 'IsDebuggerPresent');
if (pIsDbg) {{
    Interceptor.replace(pIsDbg, new NativeCallback(() => 0, 'int', []));
}}
const pChkRem = findExp('kernel32.dll', 'CheckRemoteDebuggerPresent');
if (pChkRem) {{
    Interceptor.replace(pChkRem, new NativeCallback((hProc, pb) => {{
        if (!pb.isNull()) pb.writeU32(0);
        return 1;
    }}, 'int', ['pointer', 'pointer']));
}}

let pendingChild = null;
const pCreateProc = findExp('kernel32.dll', 'CreateProcessW');
if (pCreateProc) {{
    Interceptor.attach(pCreateProc, {{
        onEnter(args) {{
            const app = args[0].isNull() ? '' : args[0].readUtf16String();
            const cmd = args[1].isNull() ? '' : args[1].readUtf16String();
            this.isHorizon = (app.toLowerCase().includes('horizon.exe') || cmd.toLowerCase().includes('horizon.exe'));
            if (this.isHorizon) {{
                const flags = args[5].toUInt32();
                args[5] = ptr(flags | 0x4);
                this.pi = args[9];
                this.cmd = cmd;
            }}
        }},
        onLeave(retval) {{
            if (this.isHorizon && retval.toInt32() !== 0 && !this.pi.isNull()) {{
                const hThread = this.pi.add(8).readPointer();
                const pid = this.pi.add(16).readU32();
                const tid = this.pi.add(20).readU32();
                pendingChild = {{ pid, tid, hThread: hThread.toString() }};
                send({{ type: 'horizon_spawned', pid, tid, hThread: hThread.toString() }});
            }}
        }}
    }});
}}

const pResume = findExp('kernel32.dll', 'ResumeThread');
if (pResume) {{
    Interceptor.attach(pResume, {{
        onEnter(args) {{
            if (pendingChild && args[0].toString() === pendingChild.hThread) {{
                send({{ type: 'horizon_pre_resume', pid: pendingChild.pid, tid: pendingChild.tid }});
                const op = recv('park_done', () => {{}});
                op.wait();
                pendingChild = null;
            }}
        }}
    }});
}}
send({{ type: 'launcher_armed', base: mod.base.toString() }});
"""


def _build_horizon_js(rvas: Dict[str, Optional[int]], hook_immediately: bool = False) -> str:
    fatal_rva = rvas.get("fatal_violation") or 0
    sec_init_rva = rvas.get("security_init") or 0
    sec_wd_rva = rvas.get("security_watchdog") or 0
    vfs_init_rva = rvas.get("vfs_init") or 0
    epk1_dec_rva = rvas.get("epk1_decrypt") or 0
    hkdf_rva = rvas.get("hkdf_epk1") or 0

    return f"""
const FATAL_RVA = 0x{fatal_rva:x};
const SEC_INIT_RVA = 0x{sec_init_rva:x};
const SEC_WD_RVA = 0x{sec_wd_rva:x};
const VFS_INIT_RVA = 0x{vfs_init_rva:x};
const EPK1_DEC_RVA = 0x{epk1_dec_rva:x};
const HKDF_RVA = 0x{hkdf_rva:x};

function findExp(dll, name) {{
    try {{
        return Process.getModuleByName(dll).findExportByName(name);
    }} catch (e) {{
        return Module.findGlobalExportByName(name);
    }}
}}

function bytesToHex(buf) {{
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}}

const pIsDbg = findExp('kernel32.dll', 'IsDebuggerPresent');
if (pIsDbg) Interceptor.replace(pIsDbg, new NativeCallback(() => 0, 'int', []));

const pChkRem = findExp('kernel32.dll', 'CheckRemoteDebuggerPresent');
if (pChkRem) {{
    Interceptor.replace(pChkRem, new NativeCallback((h, pb) => {{
        if (!pb.isNull()) pb.writeU32(0);
        return 1;
    }}, 'int', ['pointer', 'pointer']));
}}

const pNtQIP = findExp('ntdll.dll', 'NtQueryInformationProcess');
if (pNtQIP) {{
    Interceptor.attach(pNtQIP, {{
        onEnter(args) {{
            this.cls = args[1].toUInt32();
            this.buf = args[2];
            this.len = args[3].toUInt32();
        }},
        onLeave(retval) {{
            if (retval.toInt32() === 0 && !this.buf.isNull()) {{
                if (this.cls === 7 && this.len >= 8) {{
                    this.buf.writeU64(0);
                }} else if (this.cls === 30 && this.len >= 8) {{
                    this.buf.writeU64(0);
                    retval.replace(ptr(0xC0000353));
                }} else if (this.cls === 31 && this.len >= 4) {{
                    this.buf.writeU32(1);
                }}
            }}
        }}
    }});
}}

let horizonHooked = false;
let dumpedKey = null;

function installHorizonDllHooks(hBase) {{
    if (horizonHooked) return;
    horizonHooked = true;
    send({{ type: 'horizon_dll_loaded', base: hBase.toString() }});

    if (FATAL_RVA > 0) {{
        Interceptor.replace(
            hBase.add(FATAL_RVA),
            new NativeCallback((code, fatal, s1, s2) => {{
                send({{ type: 'suppressed_violation', code, fatal }});
            }}, 'void', ['uint16', 'uint8', 'pointer', 'pointer'])
        );
    }}
    if (SEC_INIT_RVA > 0) {{
        Interceptor.replace(
            hBase.add(SEC_INIT_RVA),
            new NativeCallback(() => 1, 'uint8', ['pointer'])
        );
    }}
    if (SEC_WD_RVA > 0) {{
        Interceptor.replace(
            hBase.add(SEC_WD_RVA),
            new NativeCallback(() => {{}}, 'void', ['pointer'])
        );
    }}

    if (VFS_INIT_RVA > 0) {{
        Interceptor.attach(hBase.add(VFS_INIT_RVA), {{
            onEnter(args) {{
                try {{
                    const keyPtr = args[3];
                    const shaPtr = this.context.rsp.add(0x28).readPointer();
                    const keyHex = bytesToHex(keyPtr.readByteArray(32));
                    const shaHex = shaPtr.isNull() ? '' : bytesToHex(shaPtr.readByteArray(32));
                    if (keyHex !== dumpedKey) {{
                        dumpedKey = keyHex;
                        send({{ type: 'vfs_key', source: 'VFS_init', master_key_hex: keyHex, container_sha256: shaHex }});
                    }}
                }} catch (e) {{
                    send({{ type: 'warn', msg: 'VFS_init read err: ' + e }});
                }}
            }}
        }});
    }}

    if (EPK1_DEC_RVA > 0) {{
        Interceptor.attach(hBase.add(EPK1_DEC_RVA), {{
            onEnter(args) {{
                try {{
                    const keyPtr = args[2];
                    const keyHex = bytesToHex(keyPtr.readByteArray(32));
                    if (keyHex !== dumpedKey) {{
                        dumpedKey = keyHex;
                        send({{ type: 'vfs_key', source: 'EPK1_decrypt', master_key_hex: keyHex, container_sha256: '' }});
                    }}
                }} catch (e) {{}}
            }}
        }});
    }}

    if (HKDF_RVA > 0) {{
        Interceptor.attach(hBase.add(HKDF_RVA), {{
            onEnter(args) {{
                try {{
                    const spanBegin = args[1].readPointer();
                    const spanEnd = args[1].add(8).readPointer();
                    const len = spanEnd.sub(spanBegin).toInt32();
                    if (len === 32) {{
                        const keyHex = bytesToHex(spanBegin.readByteArray(32));
                        if (keyHex !== dumpedKey) {{
                            dumpedKey = keyHex;
                            send({{ type: 'vfs_key', source: 'HKDF_epk1', master_key_hex: keyHex, container_sha256: '' }});
                        }}
                    }}
                }} catch (e) {{}}
            }}
        }});
    }}
}}

if ({'true' if hook_immediately else 'false'}) {{
    try {{
        const m = Process.getModuleByName('Horizon.dll');
        installHorizonDllHooks(m.base);
    }} catch (e) {{}}
}}

const pLoadLibExW = findExp('kernel32.dll', 'LoadLibraryExW');
if (pLoadLibExW) {{
    Interceptor.attach(pLoadLibExW, {{
        onEnter(args) {{
            this.name = args[0].isNull() ? '' : args[0].readUtf16String();
        }},
        onLeave(retval) {{
            if (!retval.isNull() && this.name.toLowerCase().includes('horizon.dll')) {{
                installHorizonDllHooks(retval);
            }}
        }}
    }});
}}

send({{ type: 'horizon_armed' }});
"""


def run_dumper(
    game_dir: str,
    out_path: str,
    timeout_sec: int = 600,
    keep_running: bool = False,
    wait_game: bool = False,
    fast_play: bool = False,
    attach_launcher: bool = False,
    skip_update_check: bool = True,
) -> Dict[str, Any]:
    if not is_admin():
        raise PermissionError(
            "Administrator privileges are required because Launcher.exe and Horizon.exe "
            "specify requireAdministrator in their PE manifests. Re-run from an "
            "Administrator terminal or pass --elevate."
        )

    launcher_path = os.path.join(game_dir, "Launcher.exe")
    horizon_exe_path = os.path.join(game_dir, "Horizon.exe")
    horizon_dll_path = os.path.join(game_dir, "Horizon.dll")
    vfs_path = os.path.join(game_dir, "gamedata.vfs")

    for p in (launcher_path, horizon_exe_path, horizon_dll_path, vfs_path):
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Missing required game file: {p}")

    print("[*] Resolving PE RVAs dynamically...", flush=True)
    resolved = resolve_all(game_dir)
    launcher_rvas = resolved["Launcher.exe"]["rvas"]
    horizon_rvas = resolved["Horizon.dll"]["rvas"]
    ep_rva = resolved["Horizon.exe"]["info"]["entry_rva"]
    print(f"    Launcher.exe RVAs: { {k: hex(v) if v else None for k, v in launcher_rvas.items()} }")
    print(f"    Horizon.dll RVAs : { {k: hex(v) if v else None for k, v in horizon_rvas.items()} }")

    device = frida.get_local_device()
    captured: Dict[str, Any] = {}
    done_evt = threading.Event()
    abort_reason: Dict[str, str] = {}

    def signal_abort(reason: str) -> None:
        if not done_evt.is_set():
            abort_reason.setdefault("reason", reason)
            done_evt.set()

    if wait_game:
        print("[*] Waiting for Horizon.exe process to appear (launch game via Launcher)...", flush=True)
        deadline = time.time() + timeout_sec
        target_pid = None
        while time.time() < deadline:
            for proc in device.enumerate_processes():
                if proc.name.lower() == "horizon.exe":
                    target_pid = proc.pid
                    break
            if target_pid is not None:
                break
            time.sleep(0.1)
        if target_pid is None:
            raise TimeoutError("Timed out waiting for Horizon.exe")

        h_sess = device.attach(target_pid)
        h_sess.on(
            "detached",
            lambda reason, _crash: signal_abort(f"Horizon.exe detached early ({reason})"),
        )
        h_script = h_sess.create_script(_build_horizon_js(horizon_rvas, hook_immediately=True))

        def on_h_msg(msg, _data):
            if msg.get("type") == "send":
                p = msg["payload"]
                print(f"[Horizon] {p}", flush=True)
                if p.get("type") == "vfs_key":
                    captured.update(p)
                    done_evt.set()

        h_script.on("message", on_h_msg)
        h_script.load()
        print("[*] Attached to Horizon.exe; waiting for VFS key usage (EPK1/HKDF)...", flush=True)
        if not done_evt.wait(timeout_sec):
            raise TimeoutError("Timed out waiting for VFS key capture")
        if "master_key_hex" not in captured:
            raise RuntimeError(abort_reason.get("reason", "VFS key was not captured"))
        if not keep_running:
            try:
                device.kill(target_pid)
            except Exception:
                pass
    else:
        spawned_launcher = False
        bypass_updates = skip_update_check or fast_play
        install_rva = (launcher_rvas.get("install_complete_check") or 0) if fast_play else 0
        diff_plan_rva = (launcher_rvas.get("diff_plan_check") or 0) if fast_play else 0
        check_play_rva = (launcher_rvas.get("checking_before_play") or 0) if bypass_updates else 0
        update_restart_rva = (launcher_rvas.get("update_restart_required") or 0) if bypass_updates else 0
        ui_cmd_dispatch_rva = (launcher_rvas.get("ui_command_dispatch") or 0) if bypass_updates else 0
        restart_flag_off = (launcher_rvas.get("restart_required_offset") or 0) if bypass_updates else 0

        if attach_launcher:
            l_pid = None
            for proc in device.enumerate_processes():
                if proc.name.lower() == "launcher.exe":
                    l_pid = proc.pid
                    break
            if l_pid is None:
                raise RuntimeError("No running Launcher.exe process found to attach to.")
            print(f"[*] Attaching to running Launcher.exe pid={l_pid}...", flush=True)
            l_sess = device.attach(l_pid)
        else:
            existing = [
                p.pid
                for p in device.enumerate_processes()
                if p.name.lower() == "launcher.exe"
            ]
            if existing:
                raise RuntimeError(
                    f"Launcher.exe is already running (pid={existing[0]}). "
                    "Launcher uses a single-instance mutex: close the open Launcher window first, "
                    "or re-run with --attach-launcher to hook the running instance."
                )
            launch_argv = [launcher_path]
            if fast_play:
                launch_argv.extend(["--headless=play", "--no-self-update"])
                print("[*] Spawning Launcher.exe (--headless=play --no-self-update) via Frida...", flush=True)
            else:
                print("[*] Spawning Launcher.exe via Frida...", flush=True)
            l_pid = device.spawn(launch_argv, cwd=game_dir)
            spawned_launcher = True
            l_sess = device.attach(l_pid)

        l_script = l_sess.create_script(
            _build_launcher_js(
                launcher_rvas.get("antidebug_check") or 0,
                install_rva,
                diff_plan_rva,
                check_play_rva,
                update_restart_rva,
                ui_cmd_dispatch_rva,
                restart_flag_off,
            )
        )

        child_state: Dict[str, Any] = {}
        h_sess = None

        def on_l_detached(reason, _crash):
            if "pid" not in child_state and not done_evt.is_set():
                signal_abort(
                    f"Launcher.exe exited/detached ({reason}) before spawning Horizon.exe"
                )

        l_sess.on("detached", on_l_detached)

        def handle_pre_resume(child_pid: int, child_tid: int) -> None:
            nonlocal h_sess
            h_proc = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, child_pid)
            h_thread = kernel32.OpenThread(THREAD_ALL_ACCESS, False, child_tid)
            if not h_proc or not h_thread:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                img_base = _get_remote_image_base(h_proc)
                entry_va = img_base + ep_rva
                orig_2b = _read_remote(h_proc, entry_va, 2)
                print(f"[*] Parking Horizon.exe pid={child_pid} at entry 0x{entry_va:x} (orig={orig_2b.hex()})", flush=True)
                _write_remote(h_proc, entry_va, b"\xeb\xfe")

                l_script.post({"type": "park_done"})

                t0 = time.time()
                while time.time() - t0 < 10.0:
                    try:
                        rip = _get_thread_rip(h_thread)
                        if rip == entry_va:
                            break
                    except Exception:
                        pass
                    time.sleep(0.01)
                else:
                    raise TimeoutError("Horizon.exe did not reach parked entry point in time")

                h_sess = device.attach(child_pid)
                h_sess.on(
                    "detached",
                    lambda reason, _crash: signal_abort(
                        f"Horizon.exe detached ({reason}) before VFS key capture"
                    ),
                )
                h_script = h_sess.create_script(_build_horizon_js(horizon_rvas, hook_immediately=False))

                def on_h_msg(msg, _data):
                    if msg.get("type") == "send":
                        p = msg["payload"]
                        print(f"[Horizon] {p}", flush=True)
                        if p.get("type") == "vfs_key":
                            captured.update(p)
                            done_evt.set()

                h_script.on("message", on_h_msg)
                h_script.load()

                kernel32.SuspendThread(h_thread)
                try:
                    _write_remote(h_proc, entry_va, orig_2b)
                finally:
                    kernel32.ResumeThread(h_thread)
                print("[*] Restored entry bytes and armed Horizon.dll hooks.", flush=True)
            finally:
                kernel32.CloseHandle(h_thread)
                kernel32.CloseHandle(h_proc)

        def on_l_msg(msg, _data):
            if msg.get("type") == "send":
                p = msg["payload"]
                print(f"[Launcher] {p}", flush=True)
                if p.get("type") == "horizon_spawned":
                    child_state["pid"] = p["pid"]
                    child_state["tid"] = p["tid"]
                elif p.get("type") == "horizon_pre_resume":
                    threading.Thread(
                        target=handle_pre_resume,
                        args=(p["pid"], p["tid"]),
                        daemon=True,
                    ).start()

        l_script.on("message", on_l_msg)
        l_script.load()
        if spawned_launcher:
            device.resume(l_pid)
        if fast_play:
            print("[*] Headless fast-play active; waiting for Horizon.exe...", flush=True)
        else:
            print(
                "[*] Launcher running. Click PLAY in the Launcher window if it does not auto-launch...",
                flush=True,
            )

        try:
            if not done_evt.wait(timeout_sec):
                raise TimeoutError("Timed out waiting for Horizon.exe VFS key capture")
            if "master_key_hex" not in captured:
                raise RuntimeError(abort_reason.get("reason", "VFS key was not captured"))
        finally:
            if not keep_running:
                if "pid" in child_state:
                    try:
                        device.kill(child_state["pid"])
                    except Exception:
                        pass
                if spawned_launcher:
                    try:
                        device.kill(l_pid)
                    except Exception:
                        pass

    master_key_hex = captured["master_key_hex"]
    master_key = bytes.fromhex(master_key_hex)

    print("[*] Verifying captured key against gamedata.vfs EVFT/EPK1 index...", flush=True)
    evf_info, index_doc = read_vfs_index(vfs_path, master_key)
    print(
        f"[+] VERIFIED! schema={index_doc.get('schema')} generation={index_doc.get('generation')} "
        f"entries={len(index_doc['entries'])}"
    )

    result = {
        "master_key_hex": master_key_hex,
        "container_sha256": captured.get("container_sha256") or "",
        "capture_source": captured.get("source"),
        "vfs_path": vfs_path,
        "vfs_schema": index_doc.get("schema"),
        "vfs_generation": index_doc.get("generation"),
        "vfs_entry_count": len(index_doc["entries"]),
        "index_sha256": evf_info.index_sha256_actual.hex(),
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "binary_sha256": {
            "Launcher.exe": resolved["Launcher.exe"]["sha256"],
            "Horizon.exe": resolved["Horizon.exe"]["sha256"],
            "Horizon.dll": resolved["Horizon.dll"]["sha256"],
        },
    }

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"[+] Key saved to: {out_path}", flush=True)
    return result


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Runtime VFS key-dumper for Eden Eternal: Horizon"
    )
    parser.add_argument(
        "--game-dir",
        default=os.environ.get("HORIZON_GAME_DIR", ""),
        help="Path to the Eden Eternal Horizon game directory (or set HORIZON_GAME_DIR)",
    )
    parser.add_argument(
        "--out",
        default="horizon_vfs_key.json",
        help="Output JSON file path for the captured VFS key",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Timeout in seconds to wait for Play / key capture",
    )
    parser.add_argument(
        "--wait-game",
        action="store_true",
        help="Attach to Horizon.exe when launched manually instead of spawning Launcher.exe",
    )
    parser.add_argument(
        "--fast-play",
        action="store_true",
        help="Use Launcher --headless=play --no-self-update and bypass loose-file completeness check to launch immediately",
    )
    parser.add_argument(
        "--attach-launcher",
        action="store_true",
        help="Attach to an already-running Launcher.exe instance instead of spawning a new one",
    )
    parser.add_argument(
        "--no-skip-update-check",
        action="store_true",
        help="Allow Launcher to enforce pre-play CDN update/completeness checks instead of bypassing them",
    )
    parser.add_argument(
        "--keep-running",
        action="store_true",
        help="Do not terminate Launcher.exe / Horizon.exe after dumping the key",
    )
    parser.add_argument(
        "--elevate",
        action="store_true",
        help="Prompt Windows UAC elevation if not already running as Administrator",
    )
    args = parser.parse_args(argv)
    if not args.game_dir:
        parser.error("--game-dir is required (or set HORIZON_GAME_DIR)")

    if not is_admin() and args.elevate:
        return relaunch_elevated()

    try:
        run_dumper(
            game_dir=args.game_dir,
            out_path=args.out,
            timeout_sec=args.timeout,
            keep_running=args.keep_running,
            wait_game=args.wait_game,
            fast_play=args.fast_play,
            attach_launcher=args.attach_launcher,
            skip_update_check=not args.no_skip_update_check,
        )
        return 0
    except PermissionError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
