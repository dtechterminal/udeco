// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/decosys"
	"github.com/dtechterminal/udeco/internal/dhcpc"
	"github.com/dtechterminal/udeco/internal/discovery"
	"github.com/dtechterminal/udeco/internal/repotest"
	"github.com/dtechterminal/udeco/internal/unit"
)

// rescueShRun runs body in sh after deploy/rescue.sh's definitions (the
// script without its command dispatch), with env added; its output.
func rescueShRun(t *testing.T, env []string, body string) string {
	t.Helper()
	text := repotest.Read(t, rescueSh)
	i := strings.LastIndex(text, "\ncase $1 in\n")
	if i < 0 {
		t.Fatalf("%s: no command dispatch", rescueSh)
	}
	cmd := exec.Command(hostSh(t), "-c", text[:i+1]+body)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

// rescue.sh's port() is the port the rescue server serves for the same
// config (rescueSSHDConfig, the server the watch starts with no agent):
// never 22 nor an explicit sshd_port, which the agent refuses, and the
// watch must not accept and report a port nothing listens on.
func TestRescueShPortAgreesWithServer(t *testing.T) {
	d := t.TempDir()
	conf := filepath.Join(d, unit.ConfigFile)
	env := []string{"UDECO_D=" + d, "UDECO_IMAGE_CONF=" + filepath.Join(d, "no-image.json")}
	for _, js := range []string{`{}`, `{"rescue_port": 2200}`, `{"rescue_port": 2200, "no_such_key": 1}`,
		`{"rescue_port": 22}`, `{"rescue_port": 22, "x": 1}`, `{"sshd_port": 2222, "rescue_port": 2222}`, `{"rescue_port": 2222}`,
		`{"sshd_port": 2300, "rescue_port": 2222}`, `{"rescue_port": 70000}`, `{"rescue_port": 0}`, `{"sshd_port": 2022}`,
		`{"rescue_port": 65535}`,
		// a number key quoted or of another type, or another key of the
		// wrong type: the server takes each number key on its own
		`{"rescue_port": "2023"}`, `{"rescue_port": 2023, "platform": 1}`, `{"platform": 1, "rescue_port": 2023}`,
		`{"rescue_port": 2023, "sshd_port": "2023"}`, `{"sshd_port": "2200", "rescue_port": 2200}`,
		`{"rescue_port": 2023.0}`, `{"rescue_port": 2023e0}`, `{"rescue_port": -2023}`, `{"rescue_port": null}`,
		`{"rescue_port": 02023}`, `{"rescue_port": 2023, "sshd_port": 2023.5}`, `{"rescue_port": true}`,
		`{"rescue_port": 2023, "rescue_port": "2024"}`, `{"rescue_port": "2024", "rescue_port": 2023}`,
		"{\n  \"rescue_port\": 2023,\n  \"platform\": 1\n}\n", "{\n  \"rescue_port\": \"2023\"\n}\n",
		// cut short past the number keys (a write that did not finish)
		`{"rescue_port": 2023, "console_ip": "10.`, `{"rescue_port": 2023`} {
		os.WriteFile(conf, []byte(js), 0o600)
		got := strings.TrimSpace(rescueShRun(t, env, "port"))
		want := strconv.Itoa(rescueSSHDConfig(conf, func(string, ...any) {}).rescuePort())
		if got != want {
			t.Errorf("%s: rescue.sh port() %s, the rescue server serves %s", js, got, want)
		}
	}
	if got := strings.TrimSpace(rescueShRun(t, env, "rm -f "+conf+"; port")); got != strconv.Itoa(defaultRescuePort) {
		t.Errorf("no config: port() %s", got)
	}
}

// rescue.sh's link-local address (llcidr) is the agent's
// (decosys.LinkLocalCIDR): the agent's link-local guard removes the
// address "whoever put it on" by comparing it with its own.
func TestRescueShLinkLocalAgreesWithAgent(t *testing.T) {
	root := t.TempDir()
	addr := filepath.Join(root, "net/br-lan/address")
	os.MkdirAll(filepath.Dir(addr), 0o755)
	for _, mac := range []string{"b0:a7:b9:3e:17:00", "b0:a7:b9:3e:00:00", "b0:a7:b9:3e:00:ff", "b0:a7:b9:3e:01:01",
		"b0:a7:b9:3e:fe:80", "b0:a7:b9:3e:ff:07", "b0:a7:b9:3e:ff:ff", "B0:A7:B9:3E:AB:CD", "not a mac", "zz:zz:zz:zz:zz:zz", ""} {
		os.WriteFile(addr, []byte(mac+"\n"), 0o644)
		got := strings.TrimSpace(rescueShRun(t, []string{"UDECO_NET=" + filepath.Join(root, "net")}, "llcidr"))
		want, ok := decosys.LinkLocalCIDR(mac)
		if !ok {
			want = ""
		}
		if got != want {
			t.Errorf("MAC %q: rescue.sh llcidr %q, the agent's %q", mac, got, want)
		}
	}
}

// With no config in $D but the image's (udeco firmware, build.sh
// --config), the watch reads the image's, as /etc/init.d/udeco hands it
// to the agent: its rescue_port is the one accepted and served, its
// llport steps around it, and the rescue server gets -config with it. A
// config put in $D later wins.
func TestRescueShImageConfig(t *testing.T) {
	u := newRescueUnit(t)
	image := filepath.Join(u.root, "etc/udeco", unit.ConfigFile)
	os.MkdirAll(filepath.Dir(image), 0o755)
	os.WriteFile(image, []byte(`{"rescue_port": 2023, "rescue_open": "always"}`), 0o600)
	env := "UDECO_IMAGE_CONF=" + image
	if got := strings.TrimSpace(rescueShRun(t, u.env(env), "conf; echo $C; port; llport; cfg rescue_open")); got != image+"\n2023\n2024\nalways" {
		t.Errorf("only the image's config: conf, port, llport, rescue_open:\n%s", got)
	}
	// rescue_open always from the image's config opens the rescue; with
	// no agent the server is started with the image's config
	u.uptime(100)
	calls := u.tick(env)
	if !strings.Contains(calls, "--dport 2023 -j ACCEPT") || !strings.Contains(calls, "udeco-ap -rescue-sshd -config "+image+"\n") {
		t.Errorf("image config: calls:\n%s", calls)
	}
	if !strings.Contains(u.events(), "rescue: open: rescue_open always") {
		t.Errorf("events.log:\n%s", u.events())
	}
	// the unit's own config wins
	own := filepath.Join(u.d, unit.ConfigFile)
	os.WriteFile(own, []byte(`{"rescue_port": 2200, "rescue_open": "always"}`), 0o600)
	calls = u.tick(env)
	if !strings.Contains(calls, "--dport 2200 -j ACCEPT") || !strings.Contains(calls, "udeco-ap -rescue-sshd -config "+own+"\n") {
		t.Errorf("own config: calls:\n%s", calls)
	}
	// stock (no image config): $D's, or none
	os.Remove(image)
	os.Remove(own)
	if got := strings.TrimSpace(rescueShRun(t, u.env(env), "conf; echo $C; port")); got != own+"\n"+strconv.Itoa(defaultRescuePort) {
		t.Errorf("no config: %s", got)
	}
}

// The watch's one-shot DHCP address is handed to the agent's DHCP client
// (udeco firmware) through the client's held file, in its format (the
// CIDR alone), when the agent holds no lease: its first bind then removes
// the address unless the new lease is the same. With a lease file there,
// the held file is left alone.
func TestRescueShDHCPAddressHeldForTheAgent(t *testing.T) {
	text := repotest.Read(t, rescueSh)
	held := discovery.LeaseFile + dhcpc.HeldSuffix
	for _, w := range []string{"[ ! -e $A/" + discovery.LeaseFile + " ]", "mv -f $A/" + held + ".$$ $A/" + held + "\n"} {
		if !strings.Contains(text, w) {
			t.Errorf("%s does not have %q", rescueSh, w)
		}
	}
	u := newRescueUnit(t)
	u.uptime(700) // boot stalled, past HOLD: DHCP is tried
	u.tick("FAKE_LEASE=192.168.0.77")
	if got := u.file("tmp/udeco/" + held); got != "192.168.0.77/22\n" {
		t.Errorf("held file %q, want the lease's CIDR", got)
	}
	if _, _, ok := strings.Cut(u.file("st/addr"), "192.168.0.77/22"); !ok {
		t.Errorf("the address was not added: %q", u.file("st/addr"))
	}

	u = newRescueUnit(t)
	u.uptime(700)
	os.WriteFile(filepath.Join(u.a, discovery.LeaseFile), []byte("{}"), 0o644)
	u.tick("FAKE_LEASE=192.168.0.78")
	if _, err := os.Stat(filepath.Join(u.a, held)); err == nil {
		t.Error("held file written beside the agent's lease file")
	}
}

// deploy/rescue.sh's event(): one line appended; past 64 KiB the ring is
// cut through a temporary file, under the flock on the agent's lock in
// the run directory when the shell has flock, else through a temporary
// name of its own; nothing is left beside the ring.
func TestRescueShEventLock(t *testing.T) {
	sh := hostSh(t)
	for _, withFlock := range []bool{true, false} {
		root := t.TempDir()
		d, a, bin := filepath.Join(root, "d"), filepath.Join(root, "a"), filepath.Join(root, "bin")
		os.MkdirAll(d, 0o755)
		// only the tools event() uses, and a fake flock that records its fd
		for _, n := range []string{"date", "mkdir", "wc", "tail", "sed", "mv", "cut", "cat"} {
			p, err := exec.LookPath(n)
			if err != nil {
				t.Skipf("no %s", n)
			}
			writeExec(t, filepath.Join(bin, n), "#!"+sh+"\nexec "+p+` "$@"`+"\n")
		}
		writeExec(t, filepath.Join(bin, "logger"), "#!"+sh+"\nexit 0\n")
		if withFlock {
			writeExec(t, filepath.Join(bin, "flock"), "#!"+sh+"\necho \"flock $*\" >>"+filepath.Join(root, "flock.calls")+"\n")
		}
		big := strings.Repeat(strings.Repeat("y", 99)+"\n", 700) // 70000 bytes
		os.WriteFile(filepath.Join(d, eventsFile), []byte(big), 0o600)
		up := filepath.Join(root, "uptime")
		os.WriteFile(up, []byte("42.00 1.00\n"), 0o644)
		rescueShRun(t, []string{"PATH=" + bin, "UDECO_D=" + d, "UDECO_A=" + a, "UDECO_UPTIME=" + up}, "event hello")
		b, _ := os.ReadFile(filepath.Join(d, eventsFile))
		if len(b) > eventMax/2 || !strings.HasSuffix(string(b), " up=42 rescue: hello\n") {
			t.Errorf("flock %v: ring %d bytes, ends %q", withFlock, len(b), b[max(0, len(b)-40):])
		}
		if ents, _ := os.ReadDir(d); len(ents) != 1 {
			t.Errorf("flock %v: %d entries beside the ring", withFlock, len(ents)-1)
		}
		calls, _ := os.ReadFile(filepath.Join(root, "flock.calls"))
		if withFlock {
			if string(calls) != "flock 8\n" {
				t.Errorf("flock calls %q", calls)
			}
			if _, err := os.Stat(filepath.Join(a, eventsLockFile)); err != nil {
				t.Errorf("no lock file in the run directory: %v", err)
			}
		}
	}
}
