#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
from dataclasses import asdict, dataclass
import errno
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from typing import Protocol, TextIO

TOOL_VERSION = "0.1.0"
SCHEMA_VERSION = "1.0"

WIN_BLOCKED_NAMES = frozenset(
    {
        "system",
        "registry",
        "memory compression",
        "secure system",
        "ntoskrnl.exe",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "winlogon.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "conhost.exe",
        "explorer.exe",
    }
)

POSIX_BLOCKED_NAMES = frozenset(
    {
        "init",
        "systemd",
        "systemd-journald",
        "systemd-udevd",
        "systemd-logind",
        "systemd-networkd",
        "systemd-resolved",
        "journald",
        "kthreadd",
        "sshd",
        "dbus-daemon",
        "dbus-broker",
        "polkitd",
        "udevd",
        "networkmanager",
        "launchd",
        "kernel_task",
        "windowserver",
        "loginwindow",
        "opendirectoryd",
        "configd",
        "mdnsresponder",
    }
)

_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@]+)@")
_FLAG_SECRET_RE = re.compile(
    r"(?i)((?:--|-)(?:password|passwd|token|secret|api[-_]?key|access[-_]?key)(?:=|\s+))([^\s'\"]+)"
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_BIDI_SET = frozenset("\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


class PortwhoError(Exception):
    def __init__(self, message: str, code: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.exit_code = exit_code


@dataclass(frozen=True, slots=True)
class SocketRow:
    port: int
    proto: str
    addr: str
    state: str
    pid: int | None


@dataclass(frozen=True, slots=True)
class ProcInfo:
    pid: int
    ppid: int | None
    name: str | None
    cmdline: str | None
    ctime: int | str | None


@dataclass(frozen=True, slots=True)
class PortBinding:
    port: int
    proto: str
    addr: str
    state: str
    pid: int | None
    process: str
    parent: str
    command: str
    ctime: int | str | None


@dataclass(frozen=True, slots=True)
class KillResult:
    pid: int | None
    process: str
    ports: list[int]
    status: str
    reason: str


class SystemBackend(Protocol):
    os_family: str

    def list_sockets(self, include_udp: bool, include_all: bool) -> list[SocketRow]: ...
    def snapshot_processes(self) -> dict[int, ProcInfo]: ...
    def enrich_process(self, pid: int, snap: dict[int, ProcInfo]) -> ProcInfo: ...
    def terminate_process(
        self, pid: int, expected_ctime: int | str | None, expected_name: str | None
    ) -> tuple[str, str]: ...


def redact_command(cmd: str) -> str:
    out = _URL_CRED_RE.sub(r"\1***@", cmd)
    out = _FLAG_SECRET_RE.sub(r"\1***", out)
    return _BEARER_RE.sub(r"\1***", out)


def sanitize_terminal(text: str) -> str:
    cleaned = _ANSI_RE.sub("", text)
    chars: list[str] = []
    for ch in cleaned:
        if ch in _BIDI_SET:
            continue
        code = ord(ch)
        if ch in "\r\n\t":
            chars.append(" ")
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            continue
        elif code > 0x7E:
            chars.append("?")
        else:
            chars.append(ch)
    return " ".join("".join(chars).split())


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


# --- Win32 ctypes structures (explicit ABI layout for x86 and x64) ---

class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", ctypes.c_uint32),
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwRemoteAddr", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", ctypes.c_uint32),
        ("dwRemotePort", ctypes.c_uint32),
        ("dwState", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MIB_UDPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class MIB_UDP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", ctypes.c_uint32),
        ("dwLocalPort", ctypes.c_uint32),
        ("dwOwningPid", ctypes.c_uint32),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.c_uint32),
        ("cntUsage", ctypes.c_uint32),
        ("th32ProcessID", ctypes.c_uint32),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", ctypes.c_uint32),
        ("cntThreads", ctypes.c_uint32),
        ("th32ParentProcessID", ctypes.c_uint32),
        ("pcPriClassBase", ctypes.c_int32),
        ("dwFlags", ctypes.c_uint32),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_uint16),
        ("MaximumLength", ctypes.c_uint16),
        ("Buffer", ctypes.c_void_p),
    ]


_TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}


class WindowsBackend:
    os_family = "windows"

    _AF_INET = 2
    _AF_INET6 = 23
    _TCP_TABLE_OWNER_PID_LISTENER = 3
    _TCP_TABLE_OWNER_PID_ALL = 5
    _UDP_TABLE_OWNER_PID = 1
    _ERR_INSUFFICIENT_BUFFER = 122
    _ERR_NOT_SUPPORTED = 50
    _ERR_NO_MORE_FILES = 18
    _TH32CS_SNAPPROCESS = 0x2
    _PROCESS_TERMINATE = 0x0001
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _SYNCHRONIZE = 0x00100000
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    _MAX_TABLE_BUF = 64 * 1024 * 1024
    _MAX_CMD_BUF = 1024 * 1024

    def __init__(self) -> None:
        self._iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        self._setup_prototypes()

    def _setup_prototypes(self) -> None:
        k32, iph, nt = self._kernel32, self._iphlpapi, self._ntdll
        iph.GetExtendedTcpTable.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
        ]
        iph.GetExtendedTcpTable.restype = ctypes.c_uint32
        iph.GetExtendedUdpTable.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.c_int,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32,
        ]
        iph.GetExtendedUdpTable.restype = ctypes.c_uint32

        k32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32FirstW.restype = ctypes.c_int
        k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.restype = ctypes.c_int
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME), ctypes.POINTER(FILETIME),
        ]
        k32.GetProcessTimes.restype = ctypes.c_int
        k32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32),
        ]
        k32.QueryFullProcessImageNameW.restype = ctypes.c_int
        k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.TerminateProcess.restype = ctypes.c_int
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.WaitForSingleObject.restype = ctypes.c_uint32

        nt.NtQueryInformationProcess.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
            ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
        ]
        nt.NtQueryInformationProcess.restype = ctypes.c_uint32

    def _query_table(self, fn, af: int, table_class: int, row_cls):
        size = ctypes.c_uint32(0)
        rc = fn(None, ctypes.byref(size), 0, af, table_class, 0)
        if rc == self._ERR_NOT_SUPPORTED:
            return []
        buf = None
        for _ in range(5):
            if rc != self._ERR_INSUFFICIENT_BUFFER:
                break
            if size.value < 4 or size.value > self._MAX_TABLE_BUF:
                raise PortwhoError("socket table buffer size out of bounds", "BACKEND_ERROR", 2)
            buf = (ctypes.c_ubyte * size.value)()
            rc = fn(ctypes.byref(buf), ctypes.byref(size), 0, af, table_class, 0)
        if rc == self._ERR_NOT_SUPPORTED:
            return []
        if rc != 0 or buf is None:
            raise PortwhoError(f"Win32 socket table query failed (code {rc})", "BACKEND_ERROR", 2)

        count = ctypes.c_uint32.from_buffer(buf, 0).value
        row_size = ctypes.sizeof(row_cls)
        if 4 + count * row_size > len(buf):
            raise PortwhoError("Win32 socket table truncated", "BACKEND_ERROR", 2)
        return [row_cls.from_buffer(buf, 4 + i * row_size) for i in range(count)]

    def list_sockets(self, include_udp: bool, include_all: bool) -> list[SocketRow]:
        rows: list[SocketRow] = []
        tcp_cls = self._TCP_TABLE_OWNER_PID_ALL if include_all else self._TCP_TABLE_OWNER_PID_LISTENER

        for r in self._query_table(self._iphlpapi.GetExtendedTcpTable, self._AF_INET, tcp_cls, MIB_TCPROW_OWNER_PID):
            port = socket.ntohs(r.dwLocalPort & 0xFFFF)
            if port == 0:
                continue
            addr = socket.inet_ntop(socket.AF_INET, r.dwLocalAddr.to_bytes(4, sys.byteorder))
            state = _TCP_STATES.get(r.dwState, "UNKNOWN") if include_all else "LISTEN"
            rows.append(SocketRow(port, "TCP", addr, state, int(r.dwOwningPid)))

        for r in self._query_table(self._iphlpapi.GetExtendedTcpTable, self._AF_INET6, tcp_cls, MIB_TCP6ROW_OWNER_PID):
            port = socket.ntohs(r.dwLocalPort & 0xFFFF)
            if port == 0:
                continue
            addr = socket.inet_ntop(socket.AF_INET6, bytes(r.ucLocalAddr))
            state = _TCP_STATES.get(r.dwState, "UNKNOWN") if include_all else "LISTEN"
            rows.append(SocketRow(port, "TCP6", addr, state, int(r.dwOwningPid)))

        if include_udp or include_all:
            for r in self._query_table(self._iphlpapi.GetExtendedUdpTable, self._AF_INET, self._UDP_TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID):
                port = socket.ntohs(r.dwLocalPort & 0xFFFF)
                if port == 0:
                    continue
                addr = socket.inet_ntop(socket.AF_INET, r.dwLocalAddr.to_bytes(4, sys.byteorder))
                rows.append(SocketRow(port, "UDP", addr, "BOUND", int(r.dwOwningPid)))

            for r in self._query_table(self._iphlpapi.GetExtendedUdpTable, self._AF_INET6, self._UDP_TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID):
                port = socket.ntohs(r.dwLocalPort & 0xFFFF)
                if port == 0:
                    continue
                addr = socket.inet_ntop(socket.AF_INET6, bytes(r.ucLocalAddr))
                rows.append(SocketRow(port, "UDP6", addr, "BOUND", int(r.dwOwningPid)))

        return rows

    def snapshot_processes(self) -> dict[int, ProcInfo]:
        snap_h = self._kernel32.CreateToolhelp32Snapshot(self._TH32CS_SNAPPROCESS, 0)
        if not snap_h or snap_h == self._INVALID_HANDLE_VALUE:
            raise PortwhoError(f"CreateToolhelp32Snapshot failed ({ctypes.get_last_error()})", "BACKEND_ERROR", 2)
        procs: dict[int, ProcInfo] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = self._kernel32.Process32FirstW(snap_h, ctypes.byref(pe))
            while ok:
                pid = int(pe.th32ProcessID)
                ppid = int(pe.th32ParentProcessID)
                name = pe.szExeFile or None
                procs[pid] = ProcInfo(pid=pid, ppid=ppid, name=name, cmdline=None, ctime=None)
                ok = self._kernel32.Process32NextW(snap_h, ctypes.byref(pe))
        finally:
            self._kernel32.CloseHandle(snap_h)
        return procs

    def _read_ctime(self, handle: int) -> int | None:
        ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not self._kernel32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
            return None
        return (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)

    def _read_cmdline(self, handle: int) -> str | None:
        buf_size = 4096
        for _ in range(4):
            buf = (ctypes.c_ubyte * buf_size)()
            ret_len = ctypes.c_uint32(0)
            st = self._ntdll.NtQueryInformationProcess(handle, 60, ctypes.byref(buf), buf_size, ctypes.byref(ret_len))
            if st in (0xC0000004, 0xC0000023, 0x80000005):
                needed = int(ret_len.value)
                if needed <= buf_size or needed > self._MAX_CMD_BUF:
                    return None
                buf_size = needed
                continue
            if st != 0:
                return None
            us = UNICODE_STRING.from_buffer_copy(buf)
            base = ctypes.addressof(buf)
            if us.Length == 0 or us.Length % 2 != 0 or not us.Buffer:
                return None
            # Ensure UNICODE_STRING.Buffer points strictly inside our caller buffer before dereferencing.
            if us.Buffer < base or us.Buffer + us.Length > base + len(buf):
                return None
            return ctypes.wstring_at(us.Buffer, us.Length // 2)
        return None

    def _read_image_path(self, handle: int) -> str | None:
        buf = ctypes.create_unicode_buffer(1024)
        size = ctypes.c_uint32(len(buf))
        if self._kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return None

    def enrich_process(self, pid: int, snap: dict[int, ProcInfo]) -> ProcInfo:
        base = snap.get(pid, ProcInfo(pid=pid, ppid=None, name=None, cmdline=None, ctime=None))
        if pid <= 4:
            return base
        h = self._kernel32.OpenProcess(self._PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
        if not h:
            return base
        try:
            ctime = self._read_ctime(h)
            cmdline = self._read_cmdline(h)
            img = self._read_image_path(h)
            name = base.name or (os.path.basename(img) if img else None)
            if not cmdline and img:
                cmdline = img
            return ProcInfo(pid=pid, ppid=base.ppid, name=name, cmdline=cmdline, ctime=ctime)
        finally:
            self._kernel32.CloseHandle(h)

    def terminate_process(
        self, pid: int, expected_ctime: int | str | None, expected_name: str | None
    ) -> tuple[str, str]:
        if pid <= 4 or expected_ctime is None:
            return "refused", "unverifiable or critical PID"
        access = self._PROCESS_TERMINATE | self._PROCESS_QUERY_LIMITED_INFORMATION | self._SYNCHRONIZE
        h = self._kernel32.OpenProcess(access, 0, pid)
        if not h:
            err = ctypes.get_last_error()
            if err == 87:  # ERROR_INVALID_PARAMETER (process already gone)
                return "already_exited", "process already exited"
            if err == 5:
                return "failed", "access denied (elevated/protected process)"
            return "failed", f"OpenProcess failed (error {err})"
        try:
            actual_ctime = self._read_ctime(h)
            if actual_ctime != expected_ctime:
                return "refused", "PID was reused by another process"
            if not self._kernel32.TerminateProcess(h, 1):
                err = ctypes.get_last_error()
                return "failed", f"TerminateProcess failed (error {err})"
            wait_rc = self._kernel32.WaitForSingleObject(h, 3000)
            if wait_rc != 0:
                return "failed", "process did not exit within 3s"
            return "killed", "terminated"
        finally:
            self._kernel32.CloseHandle(h)


# --- Pure Linux & macOS parsers (cross-platform testable) ---

_PROC_TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def _decode_proc_ip(hex_ip: str, ipv6: bool) -> str:
    if not ipv6:
        raw = int(hex_ip, 16).to_bytes(4, sys.byteorder)
        return socket.inet_ntop(socket.AF_INET, raw)
    words = b"".join(int(hex_ip[i : i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, 32, 8))
    return socket.inet_ntop(socket.AF_INET6, words)


def _parse_proc_net(text: str, *, proto: str, ipv6: bool, include_all: bool) -> list[tuple[int, str, str, str]]:
    out: list[tuple[int, str, str, str]] = []
    is_udp = proto.startswith("UDP")
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10 or ":" not in cols[1]:
            continue
        ip_hex, port_hex = cols[1].split(":", 1)
        port = int(port_hex, 16)
        if port == 0:
            continue
        st_hex = cols[3].upper()
        if is_udp:
            if not include_all and st_hex != "07":
                continue
            state = "BOUND"
        else:
            if not include_all and st_hex != "0A":
                continue
            state = _PROC_TCP_STATES.get(st_hex, "UNKNOWN")
        addr = _decode_proc_ip(ip_hex, ipv6)
        out.append((port, addr, state, cols[9]))
    return out


def _parse_proc_stat(text: str) -> tuple[str | None, int | None, int | None]:
    lp = text.find("(")
    rp = text.rfind(")")
    if lp == -1 or rp <= lp:
        return None, None, None
    name = text[lp + 1 : rp] or None
    after = text[rp + 2 :].split()
    if len(after) <= 19:
        return name, None, None
    return name, int(after[1]), int(after[19])


def _parse_lsof(text: str, *, include_udp: bool, include_all: bool) -> list[SocketRow]:
    rows: list[SocketRow] = []
    cur_pid: int | None = None
    fd_proto = fd_ip = fd_name = fd_state = ""

    def flush() -> None:
        if cur_pid is None or not fd_name or not fd_proto:
            return
        proto_up = fd_proto.upper()
        if proto_up not in ("TCP", "UDP"):
            return
        if proto_up == "UDP" and not (include_udp or include_all):
            return
        state = fd_state or ("BOUND" if proto_up == "UDP" else "UNKNOWN")
        if proto_up == "TCP" and not include_all and state != "LISTEN":
            return
        local = fd_name.split("->", 1)[0]
        if ":" not in local:
            return
        addr_raw, port_s = local.rsplit(":", 1)
        if not port_s.isdigit():
            return
        port = int(port_s)
        if port == 0:
            return
        addr = addr_raw.strip("[]")
        if addr == "*":
            addr = "::" if fd_ip == "IPv6" else "0.0.0.0"
        proto = f"{proto_up}6" if fd_ip == "IPv6" else proto_up
        rows.append(SocketRow(port, proto, addr, state, cur_pid))

    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            flush()
            cur_pid = int(val) if val.isdigit() else None
            fd_proto = fd_ip = fd_name = fd_state = ""
        elif tag == "f":
            flush()
            fd_proto = fd_ip = fd_name = fd_state = ""
        elif tag == "P":
            fd_proto = val
        elif tag == "t":
            fd_ip = val
        elif tag == "n":
            fd_name = val
        elif tag == "T" and val.startswith("ST="):
            fd_state = val[3:]
    flush()
    return rows


def _parse_ps_macos(text: str) -> dict[int, ProcInfo]:
    procs: dict[int, ProcInfo] = {}
    for line in text.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        ppid = int(parts[1]) if parts[1].isdigit() else None
        lstart = " ".join(parts[2:7])
        cmd = parts[7].strip() or None
        name = os.path.basename(cmd.split()[0]) if cmd else None
        procs[pid] = ProcInfo(pid=pid, ppid=ppid, name=name, cmdline=cmd, ctime=lstart)
    return procs


class LinuxBackend:
    os_family = "linux"

    def _inode_pid_map(self) -> dict[str, list[int]]:
        mapping: dict[str, list[int]] = {}
        try:
            proc_entries = os.listdir("/proc")
        except OSError:
            return mapping
        for entry in proc_entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            fd_dir = f"/proc/{entry}/fd"
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            for fd in fds:
                try:
                    target = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if target.startswith("socket:[") and target.endswith("]"):
                    inode = target[8:-1]
                    mapping.setdefault(inode, []).append(pid)
        return mapping

    def list_sockets(self, include_udp: bool, include_all: bool) -> list[SocketRow]:
        inode_map = self._inode_pid_map()
        tables = [("/proc/net/tcp", "TCP", False), ("/proc/net/tcp6", "TCP6", True)]
        if include_udp or include_all:
            tables.extend([("/proc/net/udp", "UDP", False), ("/proc/net/udp6", "UDP6", True)])
        rows: list[SocketRow] = []
        for path, proto, is_v6 in tables:
            try:
                text = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for port, addr, state, inode in _parse_proc_net(text, proto=proto, ipv6=is_v6, include_all=include_all):
                pids = inode_map.get(inode)
                if not pids:
                    rows.append(SocketRow(port, proto, addr, state, None))
                else:
                    for pid in pids:
                        rows.append(SocketRow(port, proto, addr, state, pid))
        return rows

    def _read_proc(self, pid: int) -> ProcInfo | None:
        try:
            stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        name, ppid, starttime = _parse_proc_stat(stat_txt)
        cmdline: str | None = None
        try:
            raw_cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
            if raw_cmd:
                cmdline = " ".join(p.decode("utf-8", "replace") for p in raw_cmd.split(b"\x00") if p)
        except OSError:
            pass
        return ProcInfo(pid=pid, ppid=ppid, name=name, cmdline=cmdline or name, ctime=starttime)

    def snapshot_processes(self) -> dict[int, ProcInfo]:
        snap: dict[int, ProcInfo] = {}
        try:
            entries = os.listdir("/proc")
        except OSError:
            return snap
        for entry in entries:
            if entry.isdigit():
                info = self._read_proc(int(entry))
                if info:
                    snap[info.pid] = info
        return snap

    def enrich_process(self, pid: int, snap: dict[int, ProcInfo]) -> ProcInfo:
        return self._read_proc(pid) or snap.get(pid, ProcInfo(pid, None, None, None, None))

    def terminate_process(
        self, pid: int, expected_ctime: int | str | None, expected_name: str | None
    ) -> tuple[str, str]:
        if pid <= 1 or expected_ctime is None:
            return "refused", "unverifiable or critical PID"
        info = self._read_proc(pid)
        if not info:
            return "already_exited", "process already exited"
        if info.ctime != expected_ctime:
            return "refused", "PID was reused by another process"
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return "already_exited", "process already exited"
        except PermissionError:
            return "failed", "permission denied"

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if not self._read_proc(pid):
                return "killed", "terminated (SIGTERM)"
            time.sleep(0.05)

        info2 = self._read_proc(pid)
        if not info2:
            return "killed", "terminated (SIGTERM)"
        if info2.ctime != expected_ctime:
            return "refused", "PID was reused before SIGKILL"
        try:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except ProcessLookupError:
            return "killed", "terminated"
        except PermissionError:
            return "failed", "permission denied on SIGKILL"

        deadline2 = time.monotonic() + 1.0
        while time.monotonic() < deadline2:
            if not self._read_proc(pid):
                return "killed", "terminated (SIGKILL)"
            time.sleep(0.05)
        return "failed", "process did not exit after SIGKILL"


class MacOSBackend:
    os_family = "darwin"

    def _run(self, cmd: list[str], *, allow_rc1: bool = False) -> str:
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PortwhoError(f"command failed ({cmd[0]}): {exc}", "BACKEND_ERROR", 2)
        if proc.returncode == 0 or (allow_rc1 and proc.returncode == 1 and not proc.stderr.strip()):
            return proc.stdout
        raise PortwhoError(proc.stderr.strip() or f"{cmd[0]} exited {proc.returncode}", "BACKEND_ERROR", 2)

    def list_sockets(self, include_udp: bool, include_all: bool) -> list[SocketRow]:
        out = self._run(["lsof", "-nP", "-i", "-F", "pcfnPtT"], allow_rc1=True)
        return _parse_lsof(out, include_udp=include_udp, include_all=include_all)

    def snapshot_processes(self) -> dict[int, ProcInfo]:
        out = self._run(["ps", "-axo", "pid=,ppid=,lstart=,command="])
        return _parse_ps_macos(out)

    def enrich_process(self, pid: int, snap: dict[int, ProcInfo]) -> ProcInfo:
        return snap.get(pid, ProcInfo(pid, None, None, None, None))

    def _verify_pid(self, pid: int, expected_ctime: int | str | None, expected_name: str | None) -> str | None:
        out = self._run(["ps", "-p", str(pid), "-o", "lstart=,comm="], allow_rc1=True).strip()
        if not out:
            return "already_exited"
        parts = out.split(None, 5)
        if len(parts) < 6:
            return "refused"
        lstart = " ".join(parts[:5])
        comm = os.path.basename(parts[5])
        if lstart != expected_ctime or (expected_name and comm != expected_name):
            return "refused"
        return None

    def terminate_process(
        self, pid: int, expected_ctime: int | str | None, expected_name: str | None
    ) -> tuple[str, str]:
        if pid <= 1 or expected_ctime is None:
            return "refused", "unverifiable or critical PID"
        chk = self._verify_pid(pid, expected_ctime, expected_name)
        if chk == "already_exited":
            return "already_exited", "process already exited"
        if chk == "refused":
            return "refused", "PID was reused by another process"
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return "already_exited", "process already exited"
        except PermissionError:
            return "failed", "permission denied"

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if self._verify_pid(pid, expected_ctime, expected_name) == "already_exited":
                return "killed", "terminated (SIGTERM)"
            time.sleep(0.05)

        if self._verify_pid(pid, expected_ctime, expected_name) == "refused":
            return "refused", "PID was reused before SIGKILL"
        try:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except ProcessLookupError:
            return "killed", "terminated"
        except PermissionError:
            return "failed", "permission denied on SIGKILL"
        return "killed", "terminated (SIGKILL)"


def select_backend(platform_name: str | None = None) -> SystemBackend:
    plat = platform_name or sys.platform
    if plat == "win32":
        return WindowsBackend()
    if plat.startswith("linux"):
        return LinuxBackend()
    if plat == "darwin":
        return MacOSBackend()
    raise PortwhoError(f"unsupported platform: {plat}", "UNSUPPORTED_PLATFORM", 2)


# --- Kill guard, filtering, formatting & CLI ---

def is_blocked_process(os_family: str, pid: int | None, name: str | None) -> bool:
    if pid is None:
        return True
    low = (name or "").strip().lower()
    if os_family == "windows":
        return pid <= 4 or low in WIN_BLOCKED_NAMES
    return pid <= 1 or low in POSIX_BLOCKED_NAMES


def ancestor_pids(backend: SystemBackend, snap: dict[int, ProcInfo], start_pid: int) -> set[int]:
    ancestors: set[int] = set()
    cur_pid: int | None = start_pid
    child_ctime: int | str | None = None
    for _ in range(64):
        if cur_pid is None or cur_pid <= 0 or cur_pid in ancestors:
            break
        info = backend.enrich_process(cur_pid, snap)
        # On Windows, if a supposed parent started AFTER its child, the parent PID was recycled.
        if (
            backend.os_family == "windows"
            and isinstance(child_ctime, int)
            and isinstance(info.ctime, int)
            and info.ctime > child_ctime
        ):
            break
        ancestors.add(cur_pid)
        child_ctime = info.ctime
        cur_pid = info.ppid
    return ancestors


def inspect_ports(
    backend: SystemBackend,
    *,
    ports_filter: set[int],
    include_udp: bool,
    include_all: bool,
) -> tuple[list[PortBinding], dict[int, ProcInfo]]:
    sockets = backend.list_sockets(include_udp=include_udp, include_all=include_all)
    if ports_filter:
        sockets = [s for s in sockets if s.port in ports_filter]
    if not sockets:
        return [], {}

    snap = backend.snapshot_processes()
    proc_cache: dict[int, ProcInfo] = {}

    def get_proc(pid: int | None) -> ProcInfo | None:
        if pid is None:
            return None
        if pid not in proc_cache:
            proc_cache[pid] = backend.enrich_process(pid, snap)
        return proc_cache[pid]

    bindings: list[PortBinding] = []
    for s in sockets:
        info = get_proc(s.pid)
        pname = info.name if info and info.name else "-"
        if not ports_filter and not include_all and is_blocked_process(backend.os_family, s.pid, info.name if info else None):
            continue
        parent_info = get_proc(info.ppid) if info and info.ppid else None
        parent_name = parent_info.name if parent_info and parent_info.name else "-"
        raw_cmd = info.cmdline if info and info.cmdline else pname
        cmd_clean = sanitize_terminal(redact_command(raw_cmd)) or "-"
        bindings.append(
            PortBinding(
                port=s.port,
                proto=s.proto,
                addr=sanitize_terminal(s.addr),
                state=sanitize_terminal(s.state),
                pid=s.pid,
                process=sanitize_terminal(pname) or "-",
                parent=sanitize_terminal(parent_name) or "-",
                command=cmd_clean,
                ctime=info.ctime if info else None,
            )
        )

    bindings.sort(key=lambda b: (b.port, b.proto, b.addr, -1 if b.pid is None else b.pid))
    return bindings, snap


def execute_kills(
    backend: SystemBackend,
    bindings: list[PortBinding],
    snap: dict[int, ProcInfo],
    *,
    yes: bool,
    dry_run: bool,
    json_out: bool,
    is_tty: bool,
    stdin: TextIO,
    stderr: TextIO,
) -> list[KillResult]:
    grouped: dict[int | None, list[PortBinding]] = {}
    for b in bindings:
        grouped.setdefault(b.pid, []).append(b)

    ancestors = ancestor_pids(backend, snap, os.getpid())
    results: list[KillResult] = []
    for pid, group in grouped.items():
        first = group[0]
        ports = sorted({g.port for g in group})
        if pid is None or first.ctime is None:
            results.append(KillResult(pid, first.process, ports, "refused", "unverifiable process identity"))
            continue
        if is_blocked_process(backend.os_family, pid, first.process):
            results.append(KillResult(pid, first.process, ports, "refused", "protected OS/system process"))
            continue
        if pid in ancestors:
            results.append(KillResult(pid, first.process, ports, "refused", "cannot terminate portwho or its parent/ancestor"))
            continue
        if dry_run:
            results.append(KillResult(pid, first.process, ports, "dry_run", "would terminate"))
            continue
        if not yes:
            if json_out or not is_tty:
                results.append(KillResult(pid, first.process, ports, "refused", "confirmation required in non-interactive mode (pass --yes)"))
                continue
            plist = ",".join(str(p) for p in ports)
            stderr.write(f"Kill PID {pid} ({first.process}) on port {plist}? [y/N]: ")
            stderr.flush()
            try:
                ans = stdin.readline().strip().lower()
            except OSError:
                ans = ""
            if ans not in ("y", "yes"):
                results.append(KillResult(pid, first.process, ports, "refused", "declined by user"))
                continue

        status, reason = backend.terminate_process(pid, first.ctime, first.process)
        results.append(KillResult(pid, first.process, ports, status, reason))
    return results


def format_table(bindings: list[PortBinding], kill_results: list[KillResult], *, dry_run: bool) -> str:
    if not bindings:
        return "No matching ports found."

    headers = ("PORT", "PROTO", "ADDR", "PID", "PROCESS", "PARENT", "COMMAND")
    rows = [
        (
            str(b.port),
            b.proto,
            b.addr,
            "-" if b.pid is None else str(b.pid),
            _truncate(b.process, 24),
            _truncate(b.parent, 24),
            _truncate(b.command, 60),
        )
        for b in bindings
    ]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    lines.extend("  ".join(r[i].ljust(widths[i]) for i in range(7)).rstrip() for r in rows)

    if kill_results:
        lines.append("")
        for kr in kill_results:
            plist = ",".join(str(p) for p in kr.ports)
            tag = kr.status.upper()
            pid_s = "-" if kr.pid is None else str(kr.pid)
            lines.append(f"[{tag}] PID {pid_s} ({kr.process}) port {plist}: {kr.reason}")

    lines.extend(["", f"Summary: {len(bindings)} listening port(s)"])
    if dry_run:
        lines[-1] += f" ({len(kill_results)} dry-run target(s))"
    return "\n".join(lines)


def format_json(
    *,
    bindings: list[PortBinding],
    kill_results: list[KillResult],
    mode: str,
    dry_run: bool,
    error: dict[str, str] | None = None,
) -> str:
    ports_payload = [
        {
            "port": b.port,
            "proto": b.proto,
            "addr": b.addr,
            "state": b.state,
            "pid": b.pid,
            "process": b.process,
            "parent": b.parent,
            "command": b.command,
        }
        for b in bindings
    ]
    summary = {
        "total_bindings": len(bindings),
        "unique_pids": len({b.pid for b in bindings if b.pid is not None}),
        "mode": mode,
        "dry_run": dry_run,
        "kill_outcomes": [asdict(k) for k in kill_results],
    }
    payload = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": TOOL_VERSION,
        "ports": ports_payload,
        "summary": summary,
        "error": error,
    }
    return json.dumps(payload, indent=2, ensure_ascii=True)


class _CLIParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise PortwhoError(message, "INVALID_USAGE", 2)


def _parse_ports(raw_ports: list[str]) -> set[int]:
    parsed: set[int] = set()
    for raw in raw_ports:
        if not raw.isascii() or not raw.isdigit():
            raise PortwhoError(f"invalid port '{raw}': expected integer 1-65535", "INVALID_PORT", 2)
        val = int(raw)
        if not (1 <= val <= 65535):
            raise PortwhoError(f"port out of range '{raw}': expected 1-65535", "INVALID_PORT", 2)
        parsed.add(val)
    return parsed


def build_parser() -> _CLIParser:
    parser = _CLIParser(prog="portwho", description="Inspect local listening ports and safely free stuck dev ports.")
    parser.add_argument("ports", nargs="*", help="Port number(s) to inspect or kill (1-65535)")
    parser.add_argument("--udp", action="store_true", help="Include bound UDP endpoints")
    parser.add_argument("--all", action="store_true", dest="include_all", help="Include all socket states and OS/system PIDs")
    parser.add_argument("--kill", action="store_true", help="Terminate process(es) holding the specified port(s)")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt for --kill")
    parser.add_argument("--dry-run", action="store_true", help="Preview --kill targets without terminating processes")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON v1.0 output")
    parser.add_argument("--version", action="version", version=f"portwho {TOOL_VERSION}")
    return parser


def run_cli(
    argv: list[str] | None = None,
    *,
    backend: SystemBackend | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    is_tty: bool | None = None,
) -> int:
    out_stream = stdout or sys.stdout
    err_stream = stderr or sys.stderr
    in_stream = stdin or sys.stdin
    for stream in (out_stream, err_stream):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except OSError:
                pass

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    want_json = "--json" in raw_argv
    mode = "inspect"
    dry_run = "--dry-run" in raw_argv

    try:
        args = build_parser().parse_args(raw_argv)
        want_json = args.as_json
        dry_run = args.dry_run
        mode = "kill" if args.kill else "inspect"

        ports_filter = _parse_ports(args.ports)
        if args.kill and not ports_filter:
            raise PortwhoError("--kill requires at least one explicit port number", "UNSAFE_KILL", 2)
        if (args.yes or args.dry_run) and not args.kill:
            raise PortwhoError("--yes and --dry-run require --kill", "INVALID_USAGE", 2)

        active_backend = backend if backend is not None else select_backend()
        bindings, snap = inspect_ports(
            active_backend,
            ports_filter=ports_filter,
            include_udp=args.udp,
            include_all=args.include_all,
        )
    except PortwhoError as exc:
        if want_json:
            out_stream.write(
                format_json(
                    bindings=[],
                    kill_results=[],
                    mode=mode,
                    dry_run=dry_run,
                    error={"code": exc.code, "message": sanitize_terminal(exc.message)},
                )
                + "\n"
            )
        else:
            err_stream.write(f"portwho: error: {sanitize_terminal(exc.message)}\n")
        return exc.exit_code

    kill_results: list[KillResult] = []
    if args.kill and bindings:
        tty_flag = is_tty if is_tty is not None else bool(hasattr(in_stream, "isatty") and in_stream.isatty())
        kill_results = execute_kills(
            active_backend,
            bindings,
            snap,
            yes=args.yes,
            dry_run=args.dry_run,
            json_out=args.as_json,
            is_tty=tty_flag,
            stdin=in_stream,
            stderr=err_stream,
        )

    if args.as_json:
        out_stream.write(
            format_json(
                bindings=bindings,
                kill_results=kill_results,
                mode=mode,
                dry_run=args.dry_run,
                error=None,
            )
            + "\n"
        )
    else:
        out_stream.write(format_table(bindings, kill_results, dry_run=args.dry_run) + "\n")

    if not bindings:
        return 1
    if any(kr.status in ("refused", "failed") for kr in kill_results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
