"""Safe, host-isolated unit tests for amnezia-ru-split (W19A-04..W19A-07)."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "amnezia-ru-split"


def load_module():
    loader = importlib.machinery.SourceFileLoader("amnezia_ru_split", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader("amnezia_ru_split", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


mod = load_module()


class NetworksValidationTests(unittest.TestCase):
    """W19A-07: strict IPv4 CIDR validation and input type checks."""

    def _write_routes(self, tmp: Path, payload: object) -> Path:
        p = tmp / "routes.json"
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    def test_rejects_multicast_rfc1918_supernets_link_local_cgnat_and_bad_types(self) -> None:
        import tempfile

        bad_cases = [
            [{"hostname": "224.0.0.0/12"}],  # multicast (is_global True in Python)
            [{"hostname": "239.0.0.0/12"}],  # multicast
            [{"hostname": "192.160.0.0/12"}],  # supernet covering RFC1918 192.168.0.0/16
            [{"hostname": "169.240.0.0/12"}],  # supernet covering link-local 169.254.0.0/16
            [{"hostname": "100.64.0.0/12"}],  # CGNAT
            [{"hostname": "198.16.0.0/12"}],  # overlaps 198.18.0.0/15 benchmarking
            [{"hostname": "192.0.0.0/12"}],  # overlaps 192.0.0.0/24 and TEST-NET-1
            [{"hostname": "10.0.0.0/12"}],  # RFC1918
            [{"hostname": "172.16.0.0/12"}],  # RFC1918
            [{"hostname": "127.0.0.0/12"}],  # loopback
            [{"hostname": "240.0.0.0/12"}],  # reserved
            [{"hostname": 12345678}],  # integer hostname accepted by ip_network if unchecked
            [{"hostname": None}],
            [{"hostname": ""}],
            ["77.88.0.0/18"],  # non-dict item
            [{"hostname": "2001:db8::/32"}],  # IPv6
        ]
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            with mock.patch.object(mod, "vpn_endpoints", return_value=[]):
                for case in bad_cases:
                    path = self._write_routes(td_path, case)
                    with self.subTest(case=case):
                        with self.assertRaises(ValueError):
                            mod.networks(path)

    def test_accepts_example_ru_sites_and_rejects_multicast_endpoint(self) -> None:
        with mock.patch.object(mod, "vpn_endpoints", return_value=["9.9.9.9"]):
            nets = mod.networks(REPO_ROOT / "examples" / "routes.ru-sites.json")
            self.assertEqual(len(nets), 162)

        with mock.patch.object(mod, "config_lines", return_value=["224.0.0.1"]):
            with self.assertRaises(ValueError):
                mod.vpn_endpoints()


class HealthHardeningTests(unittest.TestCase):
    """W19A-07: health() enforces --proto-redir =https, --, and direct routing check."""

    def test_health_uses_https_only_redirects_and_checks_direct_route(self) -> None:
        calls: list[list[str]] = []

        def fake_cmd(args: list[str], timeout: int = 20, input_text: str | None = None) -> str:
            calls.append(args)
            if args[1:5] == ["-j", "-4", "route", "get"] and args[5] == "1.1.1.1":
                return json.dumps([{"dev": "amn0"}])
            if "https://api.ipify.org" in args:
                return "9.9.9.9"
            if "https://ya.ru" in args:
                return "200 77.88.55.242"
            if args[1:5] == ["-j", "-4", "route", "get"] and args[5] == "77.88.55.242":
                return json.dumps([{"dev": "eth0", "gateway": "10.99.0.1"}])
            raise AssertionError(f"Unexpected call: {args}")

        with (
            mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/sbin/{n}"),
            mock.patch.object(mod, "command", side_effect=fake_cmd),
            mock.patch.object(mod, "vpn_endpoints", return_value=["9.9.9.9"]),
            mock.patch.object(mod, "config_lines", return_value=["ya.ru"]),
        ):
            res = mod.health()
            self.assertEqual(res, {"vpn_egress": "9.9.9.9", "direct_hosts": {"ya.ru": "200"}})

        curl_calls = [c for c in calls if c[0].endswith("/curl")]
        self.assertEqual(len(curl_calls), 2)
        for c in curl_calls:
            self.assertIn("--proto", c)
            self.assertIn("=https", c)
            self.assertIn("--proto-redir", c)
            self.assertIn("--", c)

    def test_health_rejects_direct_host_routed_via_vpn(self) -> None:
        def fake_cmd(args: list[str], timeout: int = 20, input_text: str | None = None) -> str:
            if args[1:5] == ["-j", "-4", "route", "get"] and args[5] == "1.1.1.1":
                return json.dumps([{"dev": "amn0"}])
            if "https://api.ipify.org" in args:
                return "9.9.9.9"
            if "https://ya.ru" in args:
                return "200 77.88.55.242"
            if args[1:5] == ["-j", "-4", "route", "get"] and args[5] == "77.88.55.242":
                return json.dumps([{"dev": "amn0"}])
            raise AssertionError(f"Unexpected call: {args}")

        with (
            mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/sbin/{n}"),
            mock.patch.object(mod, "command", side_effect=fake_cmd),
            mock.patch.object(mod, "vpn_endpoints", return_value=["9.9.9.9"]),
            mock.patch.object(mod, "config_lines", return_value=["ya.ru"]),
        ):
            with self.assertRaisesRegex(RuntimeError, "routed via VPN"):
                mod.health()


class BinaryResolutionAndBatchingTests(unittest.TestCase):
    """W19A-06: non-Arch binary resolution (/usr/sbin), ACCEPT before routes, isolated rollback."""

    def test_resolve_bin_finds_usr_sbin_iptables_on_debian_fedora(self) -> None:
        def fake_which(name: str, path: str | None = None) -> str | None:
            self.assertEqual(path, "/usr/sbin:/sbin:/usr/bin:/bin")
            return f"/usr/sbin/{name}"

        with mock.patch.object(mod.shutil, "which", side_effect=fake_which):
            self.assertEqual(mod.resolve_bin("iptables"), "/usr/sbin/iptables")
            self.assertEqual(mod.resolve_bin("iptables-restore"), "/usr/sbin/iptables-restore")
            self.assertEqual(mod.resolve_bin("ip"), "/usr/sbin/ip")

    def test_transition_adds_accept_rules_before_routes_and_cleans_up_after(self) -> None:
        events: list[str] = []
        target = [{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}]
        target_ep = [
            {"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "186"}
        ]

        def fake_fw_sync(rules: list[list[str]], *, add_only: bool = False) -> None:
            events.append(f"fw:add_only={add_only}:n={len(rules)}")

        def fake_ep(plan: list[dict]) -> None:
            events.append(f"ep:n={len(plan)}")

        def fake_routes(tgt: list[dict]) -> None:
            events.append(f"routes:n={len(tgt)}")

        with (
            mock.patch.object(mod, "firewall_sync", side_effect=fake_fw_sync),
            mock.patch.object(mod, "apply_endpoint_plan", side_effect=fake_ep),
            mock.patch.object(mod, "routes_transition", side_effect=fake_routes),
            mock.patch.object(mod, "observed", return_value=[]),
            mock.patch.object(mod, "firewall_rules", return_value=[]),
            mock.patch.object(mod, "endpoint_snapshot", return_value=[{"dst": "9.9.9.9/32", "absent": True}]),
        ):
            mod.transition(target, target_ep)

        self.assertEqual(
            events,
            ["fw:add_only=True:n=2", "ep:n=1", "routes:n=1", "fw:add_only=False:n=2"],
        )

    def test_transition_rollback_isolates_firewall_failure_so_routes_and_endpoints_still_rollback(
        self,
    ) -> None:
        rolled_back: list[str] = []
        before_routes = [{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}]
        before_ep = [
            {"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "boot"}
        ]
        before_fw = mod.web_rules(before_routes)

        fw_calls = 0

        def fake_fw_sync(rules: list[list[str]], *, add_only: bool = False) -> None:
            nonlocal fw_calls
            fw_calls += 1
            if fw_calls == 1:
                return  # initial add_only succeeds
            raise RuntimeError("amnvpn.110.allowNets vanished")

        def fake_routes(tgt: list[dict]) -> None:
            if tgt != before_routes:
                raise RuntimeError("simulated route failure")
            rolled_back.append("routes")

        def fake_ep(plan: list[dict]) -> None:
            if plan == before_ep:
                rolled_back.append("endpoints")

        with (
            mock.patch.object(mod, "firewall_sync", side_effect=fake_fw_sync),
            mock.patch.object(mod, "routes_transition", side_effect=fake_routes),
            mock.patch.object(mod, "apply_endpoint_plan", side_effect=fake_ep),
        ):
            with self.assertRaisesRegex(RuntimeError, "Rollback incomplete"):
                mod.transition(
                    [{"dst": "87.240.128.0/18", "gateway": "10.99.0.1", "dev": "eth0"}],
                    [{"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "186"}],
                    before_routes=before_routes,
                    before_endpoints=before_ep,
                    before_firewall=before_fw,
                )

        self.assertEqual(rolled_back, ["routes", "endpoints"])

    def test_firewall_sync_uses_iptables_restore_noflush_and_ignores_vanished_chain(self) -> None:
        calls: list[tuple[list[str], str | None]] = []
        rule = mod.web_rules([{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}])

        def fake_cmd(args: list[str], timeout: int = 20, input_text: str | None = None) -> str:
            calls.append((args, input_text))
            if args[0].endswith("/iptables-restore"):
                return ""
            return f"-N {mod.FIREWALL_CHAIN}\n"

        with (
            mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/sbin/{n}"),
            mock.patch.object(mod, "command", side_effect=fake_cmd),
        ):
            mod.firewall_sync(rule)

        restore_calls = [(a, inp) for a, inp in calls if a[0].endswith("/iptables-restore")]
        self.assertEqual(len(restore_calls), 1)
        self.assertEqual(restore_calls[0][0], ["/usr/sbin/iptables-restore", "--noflush", "-w", "3"])
        assert restore_calls[0][1] is not None
        self.assertIn("*filter\n", restore_calls[0][1])
        self.assertIn(f"-A {mod.FIREWALL_CHAIN}", restore_calls[0][1])
        self.assertIn("\nCOMMIT\n", restore_calls[0][1])

        # If chain disappears mid-batch, firewall_sync exits cleanly instead of crashing
        state_calls = 0

        def fake_vanish(args: list[str], timeout: int = 20, input_text: str | None = None) -> str:
            nonlocal state_calls
            if args[0].endswith("/iptables-restore"):
                raise RuntimeError("iptables-restore exit=1: No chain/target/match by that name")
            state_calls += 1
            return f"-N {mod.FIREWALL_CHAIN}\n" if state_calls == 1 else ""

        with (
            mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/sbin/{n}"),
            mock.patch.object(mod, "command", side_effect=fake_vanish),
        ):
            mod.firewall_sync(rule)


class LifecycleAndRollbackTests(unittest.TestCase):
    """W19A-04 & W19A-05: install default --routes, install failure rolls back endpoint routes, uninstall lifecycle."""

    def test_persistence_allows_default_routes_file_without_self_overwrite_or_delete_on_rollback(
        self,
    ) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            routes_file = root / "etc/amnezia-ru-split/routes.json"
            routes_file.parent.mkdir(parents=True, exist_ok=True)
            routes_file.write_text('[{"hostname": "77.88.0.0/18"}]', encoding="utf-8")

            owner = root / "usr/local/libexec/amnezia-ru-split"
            dispatcher = root / "etc/NetworkManager/dispatcher.d/90-amnezia-ru-split"
            service = root / "etc/systemd/system/amnezia-ru-split-direct.service"
            timer = root / "etc/systemd/system/amnezia-ru-split-direct.timer"

            with (
                mock.patch.object(mod, "OWNER", str(owner)),
                mock.patch.object(mod, "ROUTES", str(routes_file)),
                mock.patch.object(mod, "DISPATCHER", str(dispatcher)),
                mock.patch.object(mod, "SERVICE", str(service)),
                mock.patch.object(mod, "TIMER", str(timer)),
                mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/bin/{n}"),
                mock.patch.object(mod, "command", return_value=""),
            ):
                mod.persistence(routes_file)
                self.assertTrue(owner.is_file())
                self.assertTrue(routes_file.is_file())
                self.assertTrue(dispatcher.is_file())
                self.assertTrue(service.is_file())
                self.assertTrue(timer.is_file())

                # Second install must still refuse as existing installation
                with self.assertRaisesRegex(RuntimeError, "Existing installation"):
                    mod.persistence(routes_file)

            # Cleanup created files and test rollback preserves user's pre-existing ROUTES file
            for p in (owner, dispatcher, service, timer):
                p.unlink()

            with (
                mock.patch.object(mod, "OWNER", str(owner)),
                mock.patch.object(mod, "ROUTES", str(routes_file)),
                mock.patch.object(mod, "DISPATCHER", str(dispatcher)),
                mock.patch.object(mod, "SERVICE", str(service)),
                mock.patch.object(mod, "TIMER", str(timer)),
                mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/bin/{n}"),
                mock.patch.object(mod, "command", side_effect=RuntimeError("systemctl fail")),
                mock.patch.object(mod, "systemctl_best_effort"),
            ):
                with self.assertRaisesRegex(RuntimeError, "systemctl fail"):
                    mod.persistence(routes_file)
                self.assertTrue(routes_file.is_file())
                self.assertFalse(owner.exists())
                self.assertFalse(service.exists())

    def test_install_failure_rolls_back_endpoint_routes_to_preexisting_state(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            routes_file = root / "routes.json"
            routes_file.write_text('[{"hostname": "77.88.0.0/18"}]', encoding="utf-8")

            pre_existing_ep = [
                {"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "boot"}
            ]
            rollback_calls: list[tuple] = []

            def fake_rollback(br, bep, bfw) -> None:
                rollback_calls.append((br, bep, bfw))

            with (
                mock.patch.object(mod.os, "geteuid", return_value=0),
                mock.patch.object(Path, "stat", return_value=mock.Mock(st_uid=0)),
                mock.patch.object(mod, "vpn_endpoints", return_value=["9.9.9.9"]),
                mock.patch.object(mod, "physical_default", return_value={"gateway": "10.99.0.1", "dev": "eth0"}),
                mock.patch.object(mod, "observed", return_value=[]),
                mock.patch.object(mod, "observed_endpoints", return_value=[]),
                mock.patch.object(mod, "exact_endpoint_route", return_value=pre_existing_ep[0]),
                mock.patch.object(mod, "firewall_state", return_value=(True, [])),
                mock.patch.object(mod, "transition"),
                mock.patch.object(mod, "health", side_effect=RuntimeError("health failed")),
                mock.patch.object(mod, "rollback_state", side_effect=fake_rollback),
            ):
                with self.assertRaisesRegex(RuntimeError, "health failed"):
                    mod.main(["install", "--routes", str(routes_file), "--state", str(state)])

            self.assertEqual(len(rollback_calls), 1)
            self.assertEqual(rollback_calls[0][1], pre_existing_ep)
            self.assertFalse((state / "pending.json").exists())

    def test_uninstall_runs_systemctl_best_effort_inside_flock_and_keeps_endpoints(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            etc_dir = root / "etc/amnezia-ru-split"
            etc_dir.mkdir(parents=True)
            routes_file = etc_dir / "routes.json"
            endpoints_file = etc_dir / "vpn-endpoints"
            routes_file.write_text('[{"hostname": "77.88.0.0/18"}]', encoding="utf-8")
            endpoints_file.write_text("9.9.9.9\n", encoding="utf-8")
            owner = root / "owner"
            dispatcher = root / "dispatcher"
            service = root / "amnezia-ru-split-direct.service"
            timer = root / "amnezia-ru-split-direct.timer"
            for p in (owner, dispatcher, service, timer):
                p.write_text("x", encoding="utf-8")

            events: list[str] = []

            def fake_flock(_fd, _op) -> None:
                events.append("flock")

            def fake_systemctl(*subargs: str, timeout: int = 15) -> None:
                events.append(f"systemctl:{' '.join(subargs)}")

            with (
                mock.patch.object(mod.os, "geteuid", return_value=0),
                mock.patch.object(Path, "stat", return_value=mock.Mock(st_uid=0)),
                mock.patch.object(mod.fcntl, "flock", side_effect=fake_flock),
                mock.patch.object(mod, "OWNER", str(owner)),
                mock.patch.object(mod, "ROUTES", str(routes_file)),
                mock.patch.object(mod, "ENDPOINTS", str(endpoints_file)),
                mock.patch.object(mod, "DISPATCHER", str(dispatcher)),
                mock.patch.object(mod, "SERVICE", str(service)),
                mock.patch.object(mod, "TIMER", str(timer)),
                mock.patch.object(mod, "SYSTEMD_RUN_DIR", root / "no-systemd"),
                mock.patch.object(mod, "observed", return_value=[{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}]),
                mock.patch.object(mod, "observed_endpoints", return_value=[{"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0"}]),
                mock.patch.object(mod, "vpn_active", return_value=True),
                mock.patch.object(mod, "firewall_state", return_value=(True, [])),
                mock.patch.object(mod, "transition") as m_trans,
                mock.patch.object(mod, "systemctl_best_effort", side_effect=fake_systemctl),
            ):
                # Note: owned.json does NOT exist, yet uninstall must succeed!
                mod.main(["uninstall", "--state", str(state)])

            self.assertEqual(events[0], "flock")
            self.assertIn("systemctl:disable --now amnezia-ru-split-direct.timer", events[1:])
            self.assertIn("systemctl:stop amnezia-ru-split-direct.service", events[1:])
            # Endpoint route handed over to proto static while amn0 is active
            target_ep = m_trans.call_args.args[1]
            self.assertEqual(
                target_ep,
                [{"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "static"}],
            )
            self.assertTrue(endpoints_file.is_file(), "vpn-endpoints must not be deleted by uninstall")
            self.assertFalse(routes_file.exists())
            self.assertFalse(owner.exists())
            self.assertFalse(dispatcher.exists())
            self.assertFalse(service.exists())
            self.assertFalse(timer.exists())

    def test_sync_after_uninstall_with_missing_routes_exits_cleanly(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            missing_routes = root / "missing-routes.json"
            with (
                mock.patch.object(mod.os, "geteuid", return_value=0),
                mock.patch.object(Path, "stat", return_value=mock.Mock(st_uid=0)),
                mock.patch.object(mod, "transition") as m_trans,
            ):
                mod.main(["sync", "--routes", str(missing_routes), "--state", str(state)])
            m_trans.assert_not_called()

    def test_uninstall_failure_rolls_back_direct_and_endpoint_routes(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / "state"
            systemd_run = root / "run-systemd"
            systemd_run.mkdir()
            before_routes = [{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}]
            before_ep = [{"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0"}]
            rollback_calls: list[tuple] = []

            with (
                mock.patch.object(mod.os, "geteuid", return_value=0),
                mock.patch.object(Path, "stat", return_value=mock.Mock(st_uid=0)),
                mock.patch.object(mod, "OWNER", str(root / "owner")),
                mock.patch.object(mod, "ROUTES", str(root / "routes.json")),
                mock.patch.object(mod, "ENDPOINTS", str(root / "vpn-endpoints")),
                mock.patch.object(mod, "DISPATCHER", str(root / "dispatcher")),
                mock.patch.object(mod, "SERVICE", str(root / "svc")),
                mock.patch.object(mod, "TIMER", str(root / "tmr")),
                mock.patch.object(mod, "SYSTEMD_RUN_DIR", systemd_run),
                mock.patch.object(mod, "observed", return_value=before_routes),
                mock.patch.object(mod, "observed_endpoints", return_value=before_ep),
                mock.patch.object(mod, "vpn_active", return_value=True),
                mock.patch.object(mod, "firewall_state", return_value=(True, [])),
                mock.patch.object(mod, "transition"),
                mock.patch.object(mod, "systemctl_best_effort"),
                mock.patch.object(mod, "resolve_bin", side_effect=lambda n: f"/usr/bin/{n}"),
                mock.patch.object(mod, "command", side_effect=RuntimeError("daemon-reload failed")),
                mock.patch.object(
                    mod, "rollback_state", side_effect=lambda *a: rollback_calls.append(a)
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "daemon-reload failed"):
                    mod.main(["uninstall", "--state", str(state)])

            self.assertEqual(len(rollback_calls), 1)
            self.assertEqual(rollback_calls[0][0], before_routes)
            self.assertEqual(
                rollback_calls[0][1],
                [{"dst": "9.9.9.9/32", "gateway": "10.99.0.1", "dev": "eth0", "protocol": "186"}],
            )

    def test_recover_pending_supports_dict_and_legacy_list(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pending = root / "pending.json"
            marker = root / "owned.json"
            routes = [{"dst": "77.88.0.0/18", "gateway": "10.99.0.1", "dev": "eth0"}]
            eps = [{"dst": "9.9.9.9/32", "absent": True}]

            pending.write_text(json.dumps({"routes": routes, "endpoints": eps}), encoding="utf-8")
            with mock.patch.object(mod, "transition") as m_trans:
                mod._recover_pending(pending, marker)
            m_trans.assert_called_once_with(routes, eps)
            self.assertFalse(pending.exists())
            self.assertEqual(json.loads(marker.read_text(encoding="utf-8")), routes)

            pending.write_text(json.dumps(routes), encoding="utf-8")
            with mock.patch.object(mod, "transition") as m_trans:
                mod._recover_pending(pending, marker)
            m_trans.assert_called_once_with(routes, None)


if __name__ == "__main__":
    unittest.main()
