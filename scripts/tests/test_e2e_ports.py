"""Exercise the Tilt port handoff without starting a cluster or opening sockets."""

import os
import runpy
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


PORTS = runpy.run_path(str(Path(__file__).resolve().parents[2] / "test/e2e/ports.py"))


def kubectl(*lines, status=1):
    return nullcontext(SimpleNamespace(stdout=lines, returncode=status))


class E2EPortsTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        env = patch.dict(os.environ, E2E_RUN_DIR=str(self.root))
        env.start()
        self.addCleanup(env.stop)

    @patch("time.sleep")
    @patch("subprocess.Popen")
    def test_tls_reuses_kubectl_port_on_restart(self, popen, _sleep):
        for name in ("secauth", "rbacproxy"):
            with self.subTest(name=name):
                popen.reset_mock()
                # Stop at the next launch so the test never waits on the retry loop.
                popen.side_effect = [
                    kubectl(
                        "Forwarding from 127.0.0.1:32123 -> 9793\n",
                        "Handling connection for 32123\n",
                    ),
                    InterruptedError,
                ]
                with patch("builtins.print"), self.assertRaises(InterruptedError):
                    PORTS["serve"](name, "demo", "deployment/app")
                commands = [call.args[0] for call in popen.call_args_list]
                base = [
                    "kubectl", "--namespace", "demo", "port-forward",
                    "--address", "127.0.0.1", "deployment/app",
                ]
                self.assertEqual(commands, [base + [":9793"], base + ["32123:9793"]])
                self.assertEqual((self.root / f"{name}.port").read_text(), "32123")

    @patch("subprocess.Popen")
    def test_no_forwarding_line_fails_without_advertising_a_port(self, popen):
        popen.side_effect = [kubectl("Handling connection for 32123\n", status=17)]
        with patch("builtins.print"), self.assertRaises(SystemExit) as failure:
            PORTS["serve"]("secauth", "demo", "deployment/app")
        self.assertEqual(failure.exception.code, 17)
        self.assertFalse((self.root / "secauth.port").exists())
        popen.assert_called_once()

    @patch("socket.create_connection")
    @patch("http.client.HTTPConnection")
    def test_probes_use_healthz_for_http_and_tcp_for_tls(self, http, tcp):
        self.assertFalse(PORTS["probe"]("nodes"))
        (self.root / "nodes.port").write_text("32101")
        (self.root / "secauth.port").write_text("32102")
        http.return_value.getresponse.return_value.status = 200
        self.assertTrue(PORTS["probe"]("nodes"))
        self.assertTrue(PORTS["probe"]("secauth"))
        http.return_value.request.assert_called_once_with("GET", "/healthz")
        self.assertEqual(http.call_args.args, ("127.0.0.1", 32101))
        self.assertEqual(tcp.call_args.args, (("127.0.0.1", 32102),))

    @patch("os.execvp")
    def test_metrics_and_tls_urls_are_scoped_to_the_current_run(self, execute):
        for offset in (31000, 32000):
            execute.reset_mock()
            run = self.root / str(offset)
            run.mkdir()
            os.environ["E2E_RUN_DIR"] = str(run)
            for i, name in enumerate(("secrets", "nodes", "secauth", "rbacproxy")):
                (run / f"{name}.port").write_text(str(offset + i))
            PORTS["run_tests"]()
            execute.assert_called_once()
            self.assertEqual(execute.call_args.args[0], "go")
            self.assertEqual(
                os.environ["E2E_METRICS_URL"],
                f"http://127.0.0.1:{offset}/metrics,http://127.0.0.1:{offset + 1}/metrics",
            )
            self.assertEqual(os.environ["E2E_SECAUTH_URL"], f"https://127.0.0.1:{offset + 2}/metrics")
            self.assertEqual(os.environ["E2E_RBACPROXY_URL"], f"https://127.0.0.1:{offset + 3}/metrics")


if __name__ == "__main__":
    unittest.main()
