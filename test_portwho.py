from __future__ import annotations

import ctypes
import io
import json
import os
import socket
import subprocess
import sys
import time
import unittest

import portwho


class FakeBackend:
    def __init__(
        self,
        *,
        os_family: str = "windows",
        sockets: list[portwho.SocketRow] | None = None,
        procs: dict[int, portwho.ProcInfo] | None = None,
        kill_outcome: tuple[str, str] = ("killed", "terminated"),
    ) -> None:
        self.os_family = os_family
        self._sockets = sockets or []
        self._procs = procs or {}
        self._kill_outcome = kill_outcome
        self.killed_calls: list[tuple[int, int | str | None, str | None]] = []

    def list_sockets(self, include_udp: bool, include_all: bool) -> list[portwho.SocketRow]:
        out = []
        for s in self._sockets:
            if s.proto.startswith("UDP") and not (include_udp or include_all):
                continue
            if s.proto.startswith("TCP") and not include_all and s.state != "LISTEN":
                continue
            out.append(s)
        return out

    def snapshot_processes(self) -> dict[int, portwho.ProcInfo]:
        return dict(self._procs)

    def enrich_process(self, pid: int, snap: dict[int, portwho.ProcInfo]) -> portwho.ProcInfo:
        return snap.get(pid, portwho.ProcInfo(pid, None, None, None, None))

    def terminate_process(
        self, pid: int, expected_ctime: int | str | None, expected_name: str | None
    ) -> tuple[str, str]:
        self.killed_calls.append((pid, expected_ctime, expected_name))
        return self._kill_outcome


def _run(argv: list[str], backend: FakeBackend, *, stdin_text: str = "", is_tty: bool = False):
    out = io.StringIO()
    err = io.StringIO()
    rc = portwho.run_cli(
        argv,
        backend=backend,
        stdout=out,
        stderr=err,
        stdin=io.StringIO(stdin_text),
        is_tty=is_tty,
    )
    return rc, out.getvalue(), err.getvalue()


class TestCLIAndValidation(unittest.TestCase):
    def test_invalid_ports_and_flags_exit_2(self) -> None:
        be = FakeBackend()
        for argv in (
            ["0"],
            ["65536"],
            ["-1"],
            ["+80"],
            ["abc"],
            ["--kill"],
            ["--all", "--kill"],
            ["3000", "--yes"],
            ["3000", "--dry-run"],
            ["--unknown-flag"],
        ):
            rc, _, err = _run(argv, be)
            self.assertEqual(rc, 2, f"expected exit 2 for {argv}, err={err}")

    def test_json_error_schema_on_exit_2(self) -> None:
        rc, out, err = _run(["99999", "--json"], FakeBackend())
        self.assertEqual(rc, 2)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["tool_version"], "0.1.0")
        self.assertEqual(data["error"]["code"], "INVALID_PORT")

    def test_unsupported_platform_exits_2(self) -> None:
        with self.assertRaises(portwho.PortwhoError) as ctx:
            portwho.select_backend("plan9")
        self.assertEqual(ctx.exception.exit_code, 2)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_PLATFORM")


class TestPipelineAndFormatting(unittest.TestCase):
    def _sample_backend(self) -> FakeBackend:
        return FakeBackend(
            sockets=[
                portwho.SocketRow(3000, "TCP", "127.0.0.1", "LISTEN", 2001),
                portwho.SocketRow(3000, "TCP6", "::1", "LISTEN", 2001),
                portwho.SocketRow(5353, "UDP", "0.0.0.0", "BOUND", 2002),
                portwho.SocketRow(49999, "TCP", "127.0.0.1", "ESTABLISHED", 2003),
                portwho.SocketRow(445, "TCP", "0.0.0.0", "LISTEN", 4),
            ],
            procs={
                2001: portwho.ProcInfo(2001, 2000, "node.exe", "node server.js", 100),
                2000: portwho.ProcInfo(2000, 10, "WindowsTerminal.exe", "wt.exe", 50),
                2002: portwho.ProcInfo(2002, 10, "dev.exe", "dev --udp", 110),
                2003: portwho.ProcInfo(2003, 10, "client.exe", "curl", 120),
                4: portwho.ProcInfo(4, 0, "System", "System", 1),
            },
        )

    def test_default_udp_all_and_empty_match(self) -> None:
        be = self._sample_backend()
        rc, out, _ = _run([], be)
        self.assertEqual(rc, 0)
        self.assertIn("3000", out)
        self.assertNotIn("5353", out)
        self.assertNotIn("445", out)

        rc_udp, out_udp, _ = _run(["--udp"], be)
        self.assertEqual(rc_udp, 0)
        self.assertIn("5353", out_udp)

        rc_all, out_all, _ = _run(["--all"], be)
        self.assertEqual(rc_all, 0)
        self.assertIn("49999", out_all)
        self.assertIn("445", out_all)

        rc_empty, out_empty, _ = _run(["65432"], be)
        self.assertEqual(rc_empty, 1)
        self.assertIn("No matching ports found.", out_empty)

    def test_json_v1_and_ipv4_ipv6_kill_dedup(self) -> None:
        be = self._sample_backend()
        rc, out, _ = _run(["3000", "--kill", "--yes", "--json"], be)
        self.assertEqual(rc, 0)
        self.assertEqual(len(be.killed_calls), 1)
        data = json.loads(out)
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["summary"]["total_bindings"], 2)
        self.assertEqual(data["summary"]["unique_pids"], 1)
        self.assertEqual(data["summary"]["kill_outcomes"][0]["status"], "killed")

    def test_redaction_and_terminal_sanitization_cp437(self) -> None:
        be = FakeBackend(
            sockets=[portwho.SocketRow(8080, "TCP", "127.0.0.1", "LISTEN", 3001)],
            procs={
                3001: portwho.ProcInfo(
                    3001,
                    None,
                    "app\x1b[31m\u202e\u2603.exe",
                    "app --token=tok123456 Bearer secret_bearer_val https://u:pass99@db.local/x",
                    200,
                )
            },
        )
        rc, out, _ = _run(["8080"], be)
        self.assertEqual(rc, 0)
        out.encode("cp437")
        self.assertNotIn("tok123456", out)
        self.assertNotIn("secret_bearer_val", out)
        self.assertNotIn("pass99", out)
        self.assertNotIn("\x1b", out)


class TestKillSafetyGuard(unittest.TestCase):
    def test_blocks_os_processes_even_with_yes(self) -> None:
        for os_fam, pid, name in (
            ("windows", 4, "System"),
            ("windows", 700, "svchost.exe"),
            ("linux", 1, "systemd"),
            ("darwin", 1, "launchd"),
        ):
            be = FakeBackend(
                os_family=os_fam,
                sockets=[portwho.SocketRow(80, "TCP", "0.0.0.0", "LISTEN", pid)],
                procs={pid: portwho.ProcInfo(pid, 0, name, name, 1)},
            )
            rc, out, _ = _run(["80", "--kill", "--yes", "--json"], be)
            self.assertEqual(rc, 1)
            self.assertEqual(be.killed_calls, [])
            self.assertEqual(json.loads(out)["summary"]["kill_outcomes"][0]["status"], "refused")

    def test_blocks_self_ancestor_and_handles_recycled_parent_ctime(self) -> None:
        self_pid = os.getpid()
        parent_pid = 999001
        be = FakeBackend(
            sockets=[portwho.SocketRow(4000, "TCP", "127.0.0.1", "LISTEN", parent_pid)],
            procs={
                self_pid: portwho.ProcInfo(self_pid, parent_pid, "python.exe", "python", 500),
                parent_pid: portwho.ProcInfo(parent_pid, 1, "cmd.exe", "cmd.exe", 400),
            },
        )
        rc, out, _ = _run(["4000", "--kill", "--yes", "--json"], be)
        self.assertEqual(rc, 1)
        self.assertEqual(be.killed_calls, [])
        self.assertIn("parent/ancestor", out)

        # Windows dead-parent PID reuse: parent_ctime > child_ctime stops walk, so target is NOT marked ancestor
        recycled_pid = 999002
        be_recycled = FakeBackend(
            os_family="windows",
            sockets=[portwho.SocketRow(4001, "TCP", "127.0.0.1", "LISTEN", recycled_pid)],
            procs={
                self_pid: portwho.ProcInfo(self_pid, recycled_pid, "python.exe", "python", 500),
                recycled_pid: portwho.ProcInfo(recycled_pid, 1, "node.exe", "node app.js", 900),
            },
        )
        anc = portwho.ancestor_pids(be_recycled, be_recycled.snapshot_processes(), self_pid)
        self.assertNotIn(recycled_pid, anc)

    def test_refuses_missing_ctime_pid_reuse_and_nontty(self) -> None:
        be_no_ctime = FakeBackend(
            sockets=[portwho.SocketRow(5000, "TCP", "127.0.0.1", "LISTEN", 4001)],
            procs={4001: portwho.ProcInfo(4001, None, "node.exe", "node", None)},
        )
        rc, _, _ = _run(["5000", "--kill", "--yes"], be_no_ctime)
        self.assertEqual(rc, 1)
        self.assertEqual(be_no_ctime.killed_calls, [])

        be_reused = FakeBackend(
            sockets=[portwho.SocketRow(5000, "TCP", "127.0.0.1", "LISTEN", 4001)],
            procs={4001: portwho.ProcInfo(4001, None, "node.exe", "node", 123)},
            kill_outcome=("refused", "PID was reused by another process"),
        )
        rc_reuse, out_reuse, _ = _run(["5000", "--kill", "--yes"], be_reused)
        self.assertEqual(rc_reuse, 1)
        self.assertIn("REFUSED", out_reuse)

        # Non-TTY and --json refuse without --yes unless --dry-run
        rc_ntty, _, _ = _run(["5000", "--kill"], be_reused, is_tty=False)
        self.assertEqual(rc_ntty, 1)
        rc_dry, out_dry, _ = _run(["5000", "--kill", "--dry-run"], be_reused, is_tty=False)
        self.assertEqual(rc_dry, 0)
        self.assertIn("DRY_RUN", out_dry)

    def test_interactive_tty_prompt_yes_no_eof(self) -> None:
        be = FakeBackend(
            sockets=[portwho.SocketRow(5000, "TCP", "127.0.0.1", "LISTEN", 4001)],
            procs={4001: portwho.ProcInfo(4001, None, "node.exe", "node", 123)},
        )
        rc_no, _, err_no = _run(["5000", "--kill"], be, stdin_text="n\n", is_tty=True)
        self.assertEqual(rc_no, 1)
        self.assertIn("[y/N]", err_no)
        self.assertEqual(be.killed_calls, [])

        rc_eof, _, _ = _run(["5000", "--kill"], be, stdin_text="", is_tty=True)
        self.assertEqual(rc_eof, 1)

        rc_yes, _, _ = _run(["5000", "--kill"], be, stdin_text="y\n", is_tty=True)
        self.assertEqual(rc_yes, 0)
        self.assertEqual(len(be.killed_calls), 1)


class TestPureParsers(unittest.TestCase):
    def test_parse_proc_net_and_stat_with_parens(self) -> None:
        tcp_txt = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 42424\n"
            "   1: 0100007F:0BB9 0100007F:C000 01 00000000:00000000 00:00000000 00000000  1000        0 42425\n"
        )
        rows = portwho._parse_proc_net(tcp_txt, proto="TCP", ipv6=False, include_all=False)
        self.assertEqual(rows, [(3000, "127.0.0.1", "LISTEN", "42424")])

        stat_txt = "1234 (my (weird) worker) S 55 1234 1234 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n"
        name, ppid, starttime = portwho._parse_proc_stat(stat_txt)
        self.assertEqual(name, "my (weird) worker")
        self.assertEqual(ppid, 55)
        self.assertEqual(starttime, 987654)

    def test_parse_lsof_and_ps_macos(self) -> None:
        lsof_txt = (
            "p4321\ncnode\nf10\nPTCP\ntIPv6\nn[::1]:3000\nTST=LISTEN\n"
            "f11\nPUDP\ntIPv4\nn*:5353\n"
        )
        rows = portwho._parse_lsof(lsof_txt, include_udp=True, include_all=False)
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0].port, rows[0].proto, rows[0].addr, rows[0].pid), (3000, "TCP6", "::1", 4321))
        self.assertEqual((rows[1].port, rows[1].proto, rows[1].addr, rows[1].pid), (5353, "UDP", "0.0.0.0", 4321))

        ps_txt = " 4321   100 Mon Nov 30 12:00:00 2026 /usr/local/bin/node server.js --port 3000\n"
        procs = portwho._parse_ps_macos(ps_txt)
        self.assertEqual(procs[4321].ppid, 100)
        self.assertEqual(procs[4321].name, "node")
        self.assertEqual(procs[4321].ctime, "Mon Nov 30 12:00:00 2026")


class TestLiveIntegration(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows ctypes struct checks")
    def test_win32_struct_sizes(self) -> None:
        ptr_size = ctypes.sizeof(ctypes.c_void_p)
        self.assertEqual(ctypes.sizeof(portwho.MIB_TCPROW_OWNER_PID), 24)
        self.assertEqual(ctypes.sizeof(portwho.MIB_TCP6ROW_OWNER_PID), 56)
        self.assertEqual(ctypes.sizeof(portwho.MIB_UDPROW_OWNER_PID), 12)
        self.assertEqual(ctypes.sizeof(portwho.MIB_UDP6ROW_OWNER_PID), 28)
        self.assertEqual(ctypes.sizeof(portwho.FILETIME), 8)
        self.assertEqual(ctypes.sizeof(portwho.UNICODE_STRING), 16 if ptr_size == 8 else 8)
        self.assertEqual(ctypes.sizeof(portwho.PROCESSENTRY32W), 568 if ptr_size == 8 else 556)

    def test_live_ephemeral_socket_and_self_kill_refusal(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            out = io.StringIO()
            rc = portwho.run_cli([str(port), "--json"], stdout=out, stderr=io.StringIO())
            self.assertEqual(rc, 0)
            data = json.loads(out.getvalue())
            pids = {p["pid"] for p in data["ports"]}
            self.assertIn(os.getpid(), pids)

            kill_out = io.StringIO()
            rc_kill = portwho.run_cli([str(port), "--kill", "--yes", "--json"], stdout=kill_out, stderr=io.StringIO())
            self.assertEqual(rc_kill, 1)
            kdata = json.loads(kill_out.getvalue())
            self.assertEqual(kdata["summary"]["kill_outcomes"][0]["status"], "refused")
        finally:
            srv.close()

    def test_live_isolated_child_kill_and_verify(self) -> None:
        child_code = (
            "import socket, time; "
            "s=socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); "
            "print(s.getsockname()[1], flush=True); "
            "time.sleep(30)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            port_line = proc.stdout.readline().strip()
            self.assertTrue(port_line.isdigit(), f"child failed to bind: {port_line}")
            port = int(port_line)

            out = io.StringIO()
            rc = portwho.run_cli([str(port), "--kill", "--yes", "--json"], stdout=out, stderr=io.StringIO())
            self.assertEqual(rc, 0, out.getvalue())
            data = json.loads(out.getvalue())
            self.assertEqual(data["summary"]["kill_outcomes"][0]["status"], "killed")
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
