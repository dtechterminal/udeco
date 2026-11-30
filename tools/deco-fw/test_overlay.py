# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests of the firmware rootfs overlay (firmware/deco-x20/overlay), the
strip list and gen-rescue.sh, run on the host with a fake root and stub
commands. Run from the repository root:

    python3 -I -B -m unittest discover -s tools/deco-fw -p 'test_*.py'
"""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
FW = os.path.join(REPO, "firmware", "deco-x20")
OVERLAY = os.path.join(FW, "overlay")
RESET = os.path.join(OVERLAY, "etc", "rc.button", "reset")
INITD = os.path.join(OVERLAY, "etc", "init.d")
SH = shutil.which("sh")


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def read(path):
    with open(path) as f:
        return f.read()


class FakeUnit:
    """A root directory for the reset handler (UDECO_RESET_ROOT) and a bin
    directory of stub commands, each logging its argv to calls.log."""

    STUBS = ("logger", "ubus", "lua", "reboot", "sync")

    def __init__(self, d):
        self.root = os.path.join(d, "root")
        self.bin = os.path.join(d, "bin")
        self.calls = os.path.join(d, "calls.log")
        for s in self.STUBS:
            write(os.path.join(self.bin, s), f'#!/bin/sh\necho "{s} $*" >>"{self.calls}"\n', 0o755)
        for s in ("udeco", "udeco-rescue"):
            write(os.path.join(self.root, "etc", "init.d", s),
                  f'#!/bin/sh\necho "init.d/{s} $*" >>"{self.calls}"\n', 0o755)
        st = os.path.join(self.root, "tp_data", "udeco")
        write(os.path.join(st, "session", "state.json"), "{}")
        write(os.path.join(st, "controller.json"), "{}")
        write(os.path.join(st, "rescue_authorized_keys"), "ssh-ed25519 AAAA x\n")
        write(os.path.join(st, "events.log"), "old events\n")
        # bcmwifi's last-good Wi-Fi (the site's passphrases), the spectrum
        # scan and the alive record: a factory default erases them too
        write(os.path.join(st, "state", "last-good.secrets.json"), "{}")
        write(os.path.join(st, "spectrum.json"), "{}")
        write(os.path.join(st, "alive"), "{}")
        os.makedirs(os.path.join(self.root, "tmp"))
        self.uptime(100.0)

    def uptime(self, s):
        write(os.path.join(self.root, "proc", "uptime"), f"{s:.2f} 50.00\n")

    def run(self, action, **env):
        e = {"PATH": self.bin + ":/usr/bin:/bin", "ACTION": action, "BUTTON": "reset",
             "UDECO_RESET_ROOT": self.root, "UDECO_RESET_FG": "1", "UDECO_RESET_GRACE": "0",
             "UDECO_RESET_STOP_WAIT": "0", "UDECO_RESCUE_FOR": "1"}
        e.update(env)
        r = subprocess.run(stdin=subprocess.DEVNULL, args=[SH, RESET], env=e, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        assert r.returncode == 0, r.stdout
        return r

    def log(self):
        return read(self.calls) if os.path.exists(self.calls) else ""

    def path(self, *p):
        return os.path.join(self.root, *p)


class ResetButton(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.u = FakeUnit(self.d)

    def tearDown(self):
        # a rescue request's expiry timer (UDECO_RESCUE_FOR=1) may still run
        if os.path.exists(self.u.path("tmp", "udeco")):
            time.sleep(1.5)
        shutil.rmtree(self.d, ignore_errors=True)

    def press(self, held_s, **env):
        self.u.uptime(100.0)
        self.u.run("pressed")
        self.u.uptime(100.0 + held_s)
        return self.u.run("released", **env)

    def assert_state_kept(self):
        for p in (("session", "state.json"), ("controller.json",), ("rescue_authorized_keys",)):
            self.assertTrue(os.path.exists(self.u.path("tp_data", "udeco", *p)), p)
        self.assertNotIn("lua ", self.u.log())
        self.assertNotIn("reboot", self.u.log())

    def test_hold_5000ms_is_a_factory_default(self):
        # no /tmp/done_boot: the handler works mid-boot (I2)
        self.assertFalse(os.path.exists(self.u.path("tmp", "done_boot")))
        self.press(5.0)
        log = self.u.log()
        st = self.u.path("tp_data", "udeco")
        self.assertFalse(os.path.exists(os.path.join(st, "session")))
        self.assertFalse(os.path.exists(os.path.join(st, "controller.json")))
        self.assertFalse(os.path.exists(os.path.join(st, "rescue_authorized_keys")))
        for p in ("state", "spectrum.json", "alive"):
            self.assertFalse(os.path.exists(os.path.join(st, p)), p)
        self.assertEqual(read(os.path.join(st, "events.log")), "old events\n")
        self.assertIn('ubus call leds device {"state":"resetting"}', log)
        self.assertIn("init.d/udeco-rescue stop", log)
        self.assertIn("init.d/udeco stop", log)
        self.assertIn("lua -l luci.model.app_cloudfirm -e luci.model.app_cloudfirm.config_factory()", log)
        self.assertTrue(log.rstrip().endswith("reboot"), log)
        # order: LED, stop, then TP-Link's call, then the reboot
        order = [log.index(s) for s in ("ubus call leds", "init.d/udeco stop", "lua -l", "\nreboot")]
        self.assertEqual(order, sorted(order))

    def agent_stub(self, rc):
        write(self.u.path("usr", "sbin", "udeco-ap"),
              f'#!/bin/sh\necho "udeco-ap $*" >>"{self.u.calls}"\nexit {rc}\n', 0o755)

    def test_the_agents_factory_default_runs_first(self):
        # one factory default for the button and setdefault: the agent's
        self.agent_stub(0)
        self.press(5.0)
        log = self.u.log()
        self.assertIn("udeco-ap -factory-default -reason button", log)
        self.assertNotIn("lua ", log)  # the agent's job, not run twice
        self.assertTrue(log.rstrip().endswith("reboot"), log)

    def test_a_failed_agent_factory_default_falls_back(self):
        self.agent_stub(1)
        self.press(5.0)
        log = self.u.log()
        self.assertIn("udeco-ap -factory-default -reason button", log)
        self.assertFalse(os.path.exists(self.u.path("tp_data", "udeco", "controller.json")))
        order = [log.index(s) for s in ("udeco-ap -factory-default", "init.d/udeco stop", "lua -l", "\nreboot")]
        self.assertEqual(order, sorted(order))

    def test_shorter_press_opens_the_rescue_only(self):
        for held in (4.99, 0.12):
            # an expiry far off: the 1 s default could beat the read on a
            # loaded machine (its timer finds the directory gone and stops)
            self.press(held, UDECO_RESCUE_FOR="60")
            flag = self.u.path("tmp", "udeco", "rescue-open")
            self.assertTrue(read(flag).startswith("button "), held)
            self.assert_state_kept()
            os.unlink(flag)

    def test_a_bounce_is_ignored(self):
        self.press(0.02)
        self.assertFalse(os.path.exists(self.u.path("tmp", "udeco", "rescue-open")))
        self.assert_state_kept()

    def test_seen_without_a_press(self):
        self.u.run("released", SEEN="6000")
        self.assertIn("lua -l", self.u.log())

    def test_no_press_no_seen_is_ignored(self):
        self.u.run("released")
        self.assert_state_kept()

    def test_another_button_is_ignored(self):
        self.u.run("pressed", BUTTON="wps")
        self.assertFalse(os.path.exists(self.u.path("tmp", "udeco-btn")))

    def test_the_rescue_request_expires(self):
        self.press(1.0, UDECO_RESCUE_FOR="1")
        flag = self.u.path("tmp", "udeco", "rescue-open")
        self.assertTrue(os.path.exists(flag))
        deadline = time.time() + 10
        while os.path.exists(flag) and time.time() < deadline:
            time.sleep(0.2)
        self.assertFalse(os.path.exists(flag))

    def test_a_renewed_request_is_not_expired_by_the_old_timer(self):
        self.press(1.0, UDECO_RESCUE_FOR="1")
        flag = self.u.path("tmp", "udeco", "rescue-open")
        write(flag, "button 999999\n")  # a later press (or the agent) renewed it
        time.sleep(2.5)
        self.assertTrue(os.path.exists(flag))

    def test_no_handback_to_tplink(self):
        text = read(RESET)
        code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("done_boot", code)
        self.assertNotIn("reset.tplink", code)
        self.assertNotIn("jffs2reset", code)


def source_and_run(script, body, env=None):
    """Source an rc.common init script in sh (its #! is not run) with stub
    procd_* functions, then run body; returns the output."""
    stubs = ("procd_open_instance() { echo open $*; }\n"
             "procd_set_param() { echo param $*; }\n"
             "procd_append_param() { echo append $*; }\n"
             "procd_close_instance() { echo close; }\n")
    e = {"PATH": "/usr/bin:/bin"}
    e.update(env or {})
    r = subprocess.run(stdin=subprocess.DEVNULL, args=[SH, "-c", f"{stubs}. '{script}'\n{body}"], env=e,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
    if r.returncode != 0:
        raise AssertionError(r.stdout)
    return r.stdout


class InitScripts(unittest.TestCase):
    def test_every_overlay_script_parses(self):
        for d, _dirs, files in os.walk(OVERLAY):
            for f in files:
                p = os.path.join(d, f)
                if read(p).startswith("#!"):
                    r = subprocess.run(stdin=subprocess.DEVNULL, args=[SH, "-n", p], stderr=subprocess.PIPE, text=True)
                    self.assertEqual(r.returncode, 0, f"{p}: {r.stderr}")
                    self.assertTrue(os.stat(p).st_mode & stat.S_IXUSR, f"{p} is not executable")
                    self.assertIn("SPDX-License-Identifier: GPL-2.0-or-later", read(p), p)

    def start_of(self, name):
        m = re.search(r"^START=(\d\d)$", read(os.path.join(INITD, name)), re.M)
        return int(m.group(1))

    def test_boot_order(self):
        # after phyLinkDown (S11); the watchdog before anything that can
        # stall; defaults before network (S25); the agent after wan (S84)
        # and before done (S95)
        self.assertEqual(self.start_of("phy_restore"), 12)
        self.assertLess(self.start_of("udeco-rescue"), 20)
        self.assertGreater(self.start_of("udeco-rescue"), self.start_of("phy_restore"))
        self.assertTrue(20 < self.start_of("udeco-defaults") < 25)
        self.assertTrue(84 < self.start_of("udeco") < 95)

    def test_the_agent_is_a_respawned_procd_instance(self):
        p = os.path.join(INITD, "udeco")
        with tempfile.TemporaryDirectory() as d:
            prog = os.path.join(d, "udeco-ap")
            write(prog, "#!/bin/sh\n", 0o755)
            env = f"PROG='{prog}' CONF='{d}/none.json' IMAGE_CONF='{d}/image.json'\n"
            out = source_and_run(p, env + "start_service")
            self.assertIn(f"param command {prog}", out)
            self.assertIn("param respawn 3600 5 0", out)
            self.assertNotIn("-config", out)
            write(os.path.join(d, "image.json"), "{}")
            out = source_and_run(p, env + "start_service")
            self.assertIn(f"append command -config {d}/image.json", out)
            write(os.path.join(d, "none.json"), "{}")
            out = source_and_run(p, env + "start_service")
            self.assertNotIn("-config", out)  # the unit's own config wins
        self.assertIn("USE_PROCD=1", read(p))

    def test_the_watchdog_is_its_own_instance(self):
        p = os.path.join(INITD, "udeco-rescue")
        with tempfile.TemporaryDirectory() as d:
            prog = os.path.join(d, "udeco-rescue")
            write(prog, "#!/bin/sh\n", 0o755)
            out = source_and_run(p, f"PROG='{prog}'\nstart_service")
            self.assertIn(f"param command /bin/sh {prog} watch", out)
            self.assertIn("param respawn 3600 5 0", out)

    # a fake uci: logs every call; `show firewall` prints the includes left
    # in includes.txt; `delete firewall.@include[N]` removes line N; a
    # delete of an option the unit's config does not have fails, as uci's
    # "Entry not found" does
    FAKE_UCI = r"""#!/bin/sh
echo "uci $*" >>"$UCI_LOG"
[ "$1" = -q ] && shift
case "$1 $2" in
"show firewall")
	i=0
	while IFS= read -r p; do
		echo "firewall.@include[$i]=include"
		echo "firewall.@include[$i].path='$p'"
		i=$((i + 1))
	done <"$UCI_INC"
	echo "firewall.@zone[0]=zone"
	;;
"delete firewall.@include"*)
	n=${2#firewall.@include[}; n=${n%]}
	sed "$((n + 1))d" "$UCI_INC" >"$UCI_INC.new" && mv "$UCI_INC.new" "$UCI_INC"
	;;
"delete network.lan.gateway" | "delete network.lan.dns") exit 1 ;;
esac
exit 0
"""

    def run_defaults(self, d, includes, crontab=None):
        log = os.path.join(d, "uci.log")
        inc = os.path.join(d, "includes.txt")
        write(inc, "".join(p + "\n" for p in includes))
        write(os.path.join(d, "bin", "uci"), self.FAKE_UCI, 0o755)
        write(os.path.join(d, "bin", "logger"), "#!/bin/sh\n", 0o755)
        cron = os.path.join(d, "crontab")
        if crontab is not None:
            write(cron, crontab)
        defaults = os.path.join(OVERLAY, "etc", "udeco", "uci-defaults")
        source_and_run(os.path.join(INITD, "udeco-defaults"), "boot",
                       {"PATH": f"{d}/bin:/usr/bin:/bin", "UDECO_DEFAULTS": defaults, "UDECO_CRONTAB": cron,
                        "UCI_LOG": log, "UCI_INC": inc})
        return read(log), read(inc), (read(cron) if crontab is not None else None)

    def test_defaults_are_applied_to_ram_only(self):
        with tempfile.TemporaryDirectory() as d:
            got, _, _ = self.run_defaults(d, [])
            self.assertIn("uci -q set sysmode.sysmode.mode=AP", got)
            # the agent's own DHCP client holds the lease: netifd runs none
            self.assertIn("uci -q set network.lan.proto=none", got)
            self.assertNotIn("network.lan.proto=dhcp", got)
            self.assertIn("uci -q delete network.lan.ipaddr", got)
            self.assertIn("uci -q commit network", got)
            self.assertNotIn("commit firewall", got)  # nothing to remove
        text = read(os.path.join(INITD, "udeco-defaults"))
        self.assertNotIn("nvrammanager", text)
        self.assertNotIn("192.168.0.1", read(os.path.join(OVERLAY, "etc", "udeco", "uci-defaults")))

    def test_defaults_lines_are_independent(self):
        # a delete of a missing option (gateway, dns) fails its own line
        # only: every later line still runs
        with tempfile.TemporaryDirectory() as d:
            got, _, _ = self.run_defaults(d, [])
            lines = [l for l in read(os.path.join(OVERLAY, "etc", "udeco", "uci-defaults")).splitlines() if l and not l.startswith("#")]
            for l in lines:
                self.assertIn("uci -q " + l.replace("'", ""), got)
            self.assertNotIn("batch", got)

    def test_defaults_drop_the_stock_deployment_boot_hook(self):
        # a unit flashed from the stock deployment: TP-Link's user-config
        # still has the firewall include for /data/persist_shell.sh, and
        # cron a line running it; both go (RAM only), TP-Link's own stay
        with tempfile.TemporaryDirectory() as d:
            cron = "*/1 * * * * /data/persist_shell.sh\n*/10 * * * * /usr/bin/dwds_tpbr_check\n* * * * * sh /tp_data/udeco/start.sh\n"
            got, left, cron_left = self.run_defaults(
                d, ["/etc/firewall.tp", "/data/persist_shell.sh", "/tp_data/udeco/fw.sh", "/usr/share/x.sh"], cron)
            self.assertEqual(left, "/etc/firewall.tp\n/usr/share/x.sh\n")
            self.assertIn("uci -q commit firewall", got)
            self.assertEqual(cron_left, "*/10 * * * * /usr/bin/dwds_tpbr_check\n")

    def test_phy_restore_uses_phylinkup_calls_in_the_background(self):
        text = read(os.path.join(INITD, "phy_restore"))
        self.assertIn("echo write45 2 0x7 0xffe0 0x1140 >/proc/driver/phy/cmd", text)
        self.assertIn('ethctl "$e" phy-power up', text)
        self.assertIn("phy_up </dev/null >/dev/null 2>&1 &", text)

    def test_rescue_keys_placeholder_has_no_key(self):
        for l in read(os.path.join(OVERLAY, "etc", "udeco", "rescue_authorized_keys")).splitlines():
            self.assertTrue(l == "" or l.startswith("#"), l)


class StripList(unittest.TestCase):
    def entries(self):
        out = []
        for n, line in enumerate(read(os.path.join(FW, "strip.txt")).splitlines(), 1):
            f = line.split("#", 1)[0].split()
            if f:
                out.append((n, f))
        return out

    def test_syntax(self):
        for n, f in self.entries():
            self.assertIn(f[0], ("service", "link", "path", "keep"), n)
            self.assertTrue(2 <= len(f) <= 3, n)
            if len(f) == 3:
                self.assertEqual(f[2], "prod", n)
                self.assertNotEqual(f[0], "keep", n)
            self.assertFalse(f[1].startswith("/") or ".." in f[1], n)

    def test_no_kept_service_is_stripped(self):
        keep = {f[1] for _, f in self.entries() if f[0] == "keep"}
        gone = {f[1] for _, f in self.entries() if f[0] in ("service", "link")}
        self.assertEqual(keep & gone, set())

    def test_tplink_listeners_go(self):
        e = {(f[0], f[1]): f[2:] for _, f in self.entries()}
        for s in ("telnet", "tmpsvr", "uhttpd", "tpmodules"):
            self.assertEqual(e.get(("service", s)), [], s)
        self.assertEqual(e.get(("service", "dropbear")), ["prod"])
        for p in ("usr/sbin/telnetd", "usr/bin/tmpsvr", "usr/bin/tddp"):
            self.assertEqual(e.get(("path", p)), [], p)


class GenRescue(unittest.TestCase):
    SRC = os.path.join(REPO, "deploy", "rescue.sh")
    GEN = os.path.join(HERE, "gen-rescue.sh")

    def test_made_from_deploy_rescue_sh(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "udeco-rescue")
            subprocess.run(stdin=subprocess.DEVNULL, args=[SH, self.GEN, self.SRC, out], check=True)
            text = read(out)
            code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
            self.assertIn("R=${UDECO_R:-/usr/sbin}", code)
            self.assertIn("while [ -f /usr/sbin/udeco-rescue ]; do", code)
            self.assertIn("-s /usr/sbin/udeco-rescue", code)
            for bad in ("$D/reset.sh", "$D/rescue.sh", "/tmp/udeco-bin", "$D/udeco-ap "):
                self.assertNotIn(bad, code)
            self.assertTrue(os.stat(out).st_mode & stat.S_IXUSR)
            # the rest is deploy/rescue.sh line for line
            src = read(self.SRC).splitlines()
            gen = text.splitlines()
            self.assertEqual(len(gen), len(src) + 2)
            changed = [l for l in gen if l not in src]
            self.assertLessEqual(len(changed), 12, changed)

    def test_the_watchdog_reads_the_agents_config(self):
        # the config /etc/init.d/udeco hands the agent: the unit's own,
        # else the image's (build.sh --config); the watchdog's rescue port,
        # its link-local port and its rescue server's -config follow it
        init = read(os.path.join(INITD, "udeco"))
        conf = re.search(r"^CONF=(\S+)$", init, re.M).group(1)
        image = re.search(r"^IMAGE_CONF=(\S+)$", init, re.M).group(1)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "udeco-rescue")
            subprocess.run(stdin=subprocess.DEVNULL, args=[SH, self.GEN, self.SRC, out], check=True)
            text = read(out)
            self.assertIn("D=${UDECO_D:-%s}\n" % os.path.dirname(conf), text)
            self.assertIn("IMAGE_CONF=${UDECO_IMAGE_CONF:-%s}" % image, text)
            self.assertIn("\tC=$D/%s\n" % os.path.basename(conf), text)
            self.assertIn("[ -f $C ] || [ ! -f $IMAGE_CONF ] || C=$IMAGE_CONF", text)
            self.assertIn("$b -rescue-sshd $arg -config $C ", text)
            body = text[:text.rindex("\ncase $1 in\n") + 1] + "conf; echo $C; port; llport\n"
            tp = os.path.join(d, "tp_data")
            os.makedirs(tp)
            img = os.path.join(d, "image.json")
            write(img, '{"rescue_port": 2023}\n')
            env = {"PATH": "/usr/bin:/bin", "UDECO_D": tp, "UDECO_IMAGE_CONF": img}

            def run():
                r = subprocess.run(stdin=subprocess.DEVNULL, args=[SH, "-c", body], env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, r.stdout)
                return r.stdout.split()

            self.assertEqual(run(), [img, "2023", "2024"])  # only the image's
            own = os.path.join(tp, "udeco-ap.json")
            write(own, '{"rescue_port": 2200}\n')
            self.assertEqual(run(), [own, "2200", "2023"])  # the unit's own wins
            os.remove(img)
            os.remove(own)
            self.assertEqual(run(), [own, "2022", "2023"])  # none: the defaults

    def test_a_moved_source_fails(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "rescue.sh")
            write(src, read(self.SRC).replace("for b in $R/udeco-ap $D/udeco-ap; do", "for b in $R/udeco-ap; do"))
            r = subprocess.run(stdin=subprocess.DEVNULL, args=[SH, self.GEN, src, os.path.join(d, "out")],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("occurs 0 times", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(d, "out")))


if __name__ == "__main__":
    unittest.main()
