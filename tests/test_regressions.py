"""Regression tests for the bugs fixed in 2.1.0."""

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nvmon import settings as settings_mod
from nvmon import ssh
from nvmon.inventory import Device, Link
from nvmon.metrics.isolate import analyze
from nvmon.models import FAIL, DeviceReport, PortSample
from nvmon.outputs import exporter, jira, prometheus
from nvmon.settings import Settings


def sample(device, role, port, rx=-3.0):
    return PortSample(device, role, "ubuntu", port, oper="up", admin="up", media="optical",
                      dom={"rx_power_dbm": [rx], "tx_power_dbm": [0.0]})


LINK = Link("leaf1", "swp1", "dgx1", "ens1", media="optical")


class StableFaultLabels(unittest.TestCase):
    def test_same_fault_keeps_same_series_when_readings_change(self):
        s = Settings()
        series = set()
        for rx in (-31.0, -31.2, -31.4):
            samples = [sample("leaf1", "switch", "swp1"), sample("dgx1", "server", "ens1", rx)]
            text = prometheus.build(samples, analyze(samples, [LINK], s.thresholds), prefix="nvmon")
            series |= {ln.rsplit(" ", 1)[0] for ln in text.splitlines() if ln.startswith("nvmon_link_fault_info{")}
        self.assertEqual(len(series), 1, series)
        self.assertIn('component="cable"', series.pop())


class FakeJira:
    def __init__(self):
        self.key, self.created, self.comments = None, 0, 0

    def find_open(self, label):
        return self.key

    def create(self, fields):
        self.created += 1
        self.key = "NET-1"
        return self.key

    def comment(self, key, text):
        self.comments += 1


class NoJiraCommentSpam(unittest.TestCase):
    def test_unchanged_faults_create_one_ticket_and_no_comments(self):
        s = settings_mod.set_current(Settings())
        self.addCleanup(settings_mod.set_current, Settings())
        s.prometheus.outputs, s.prometheus.health_check_every = [], 5
        s.jira.enabled, s.jira.dry_run, s.jira.project_key = True, False, "NET"
        report = DeviceReport("leaf1", "ubuntu", "switch", "10.0.0.1")
        report.add("OS", FAIL, "wrong version")
        devices = [Device("leaf1", "cumulus", "switch", "10.0.0.1"), Device("dgx1", "ubuntu", "server", "10.0.0.2")]
        by_name = {"leaf1": [sample("leaf1", "switch", "swp1")], "dgx1": [sample("dgx1", "server", "ens1", -31.0)]}
        fake, state = FakeJira(), exporter.State()

        def callback(reports, results):
            jira.raise_tickets(jira.findings_from(reports, results), s, client=fake)

        def checks(device, _settings):
            return report if device.name == "leaf1" else DeviceReport("dgx1", "ubuntu", "server", "10.0.0.2")

        with tempfile.TemporaryDirectory() as tmp:
            s.general.state_dir = tmp
            with mock.patch.object(exporter, "collect_device", lambda d, links, st: (by_name[d.name], None)), \
                    mock.patch.object(exporter, "run_device_checks", checks):
                for cycle in range(12):
                    exporter.run_cycle(devices, [LINK], s, state, cycle, callback)
        self.assertEqual((fake.created, fake.comments), (1, 0))


class LocalSession(ssh.SSHSession):
    """Runs commands in a local shell with a fake `sudo` that allows only `ethtool`, like a tight sudoers file."""

    def __init__(self, bin_dir, password=None):
        super().__init__("local", "u", password=password, settings=Settings())
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    def run(self, command, timeout=None, _stdin_data=None):
        p = subprocess.run(["sh", "-c", command], input=_stdin_data or "", capture_output=True, text=True, env=self.env)
        return ssh.CmdResult(command, p.returncode, p.stdout.strip(), p.stderr.strip())


FAKE_SUDO = """#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -n) shift ;;
    -S) read -r pw; [ "$pw" = "secret" ] || { echo "bad password" >&2; exit 1; }; shift ;;
    -p) shift 2 ;;
    *) break ;;
  esac
done
[ "$1" = "ethtool" ] || { echo "sudo: $1 not allowed" >&2; exit 1; }
exec "$@"
"""


@unittest.skipIf(os.name == "nt", "needs a POSIX shell")
class LeastPrivilegeSudo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for name, body in (("sudo", FAKE_SUDO), ("ethtool", '#!/bin/sh\necho "module $2"\n')):
            path = Path(self.tmp.name) / name
            path.write_text(body)
            path.chmod(path.stat().st_mode | stat.S_IEXEC)

    def test_single_and_batched_commands_run_the_binary_directly(self):
        for password in (None, "secret"):
            with self.subTest(password=bool(password)):
                sess = LocalSession(self.tmp.name, password)
                self.assertEqual(sess.run_any("sudo:ethtool -m ens1").stdout, "module ens1")
                got = sess.run_many(["sudo:ethtool -m ens1", "echo plain", "sudo:ethtool -m ens2"])
                self.assertEqual([r.stdout for r in got], ["module ens1", "plain", "module ens2"])
                self.assertTrue(all(r.ok for r in got))

    def test_disallowed_command_fails(self):
        self.assertFalse(LocalSession(self.tmp.name).run_any("sudo:cat /etc/shadow").ok)


class SafeDefaults(unittest.TestCase):
    def test_unknown_ssh_hosts_are_rejected_by_default(self):
        self.assertEqual(Settings().ssh.host_key_policy, "reject")


if __name__ == "__main__":
    unittest.main()
