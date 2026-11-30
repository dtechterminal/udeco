// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/repotest"
)

// ctlMACStep is deploy/deco-ap.sh's --controller-mac step as the unit runs
// it: the remote heredoc rendered by bash with CFG and controller_mac.
func ctlMACStep(t *testing.T, cfg, mac string) string {
	t.Helper()
	text := repotest.Read(t, decoDeploy)
	const open = "if [ -n \"$controller_mac\" ]; then\n\tremote <<EOF\n"
	i := strings.Index(text, open)
	if i < 0 {
		t.Fatal("deploy/deco-ap.sh has no --controller-mac step")
	}
	body := text[i+len(open):]
	j := strings.Index(body, "\nEOF\nfi\n")
	if j < 0 {
		t.Fatal("the --controller-mac step does not end with EOF and fi")
	}
	render := "CFG='" + cfg + "' controller_mac='" + mac + "'\ncat <<EOF\n" + body[:j] + "\nEOF\n"
	out, err := exec.Command(bashPath(t), "-c", render).CombinedOutput()
	if err != nil {
		t.Fatalf("render: %v\n%s", err, out)
	}
	return string(out)
}

// --controller-mac adds controller_mac as the first key of a config that
// opens with "{" on its own line (as the script writes one) and has none,
// and leaves any other config as it is; the result is a config the agent
// takes, still 0600. The flag's own check refuses what the agent's would.
func TestDeployControllerMAC(t *testing.T) {
	sh := hostSh(t)
	written := "{\n  \"inform_url\": \"http://192.168.0.1:8080/inform\",\n  \"console_ip\": \"192.168.0.1\",\n  \"model\": \"UAL6\"\n}\n"
	for _, c := range []struct {
		name, cfg string
		added     bool
	}{
		{"the script's config", written, true},
		{"has one", "{\n  \"controller_mac\": \"70:a7:41:00:00:09\",\n" + written[2:], false},
		{"one line", "{\"inform_url\": \"http://192.168.0.1:8080/inform\", \"console_ip\": \"192.168.0.1\"}\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "udeco-ap.json")
			if err := os.WriteFile(p, []byte(c.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			step := ctlMACStep(t, p, ucgMAC)
			out, err := exec.Command(sh, "-c", step).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			b, _ := os.ReadFile(p)
			if !c.added {
				if string(b) != c.cfg {
					t.Errorf("changed:\n%s", b)
				}
				return
			}
			cfg, err := parseConfig(b)
			if err != nil || cfg.ControllerMAC != ucgMAC {
				t.Fatalf("%v %+v\n%s", err, cfg, b)
			}
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("mode %v %v", fi.Mode(), err)
			}
			if !strings.Contains(string(out), "controller_mac "+ucgMAC+" added") {
				t.Errorf("output %q", out)
			}
			// a second deploy keeps it
			out, _ = exec.Command(sh, "-c", ctlMACStep(t, p, ucgMAC2)).CombinedOutput()
			if b2, _ := os.ReadFile(p); string(b2) != string(b) || !strings.Contains(string(out), "keeping the controller_mac") {
				t.Errorf("second run changed it:\n%s\n%s", b2, out)
			}
		})
	}
	for _, m := range []string{cfeRecoveryMAC, "01:00:5e:00:00:01", "00:00:00:00:00:00", "70:a7:41:00:00", "x"} {
		out, err := exec.Command(bashPath(t), "../../deploy/deco-ap.sh", "--controller-mac", m, "192.168.0.205").CombinedOutput()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), "--controller-mac") {
			t.Errorf("--controller-mac %s: %v %s", m, err, out)
		}
		if _, err := pinnableMAC(m); err == nil {
			t.Errorf("the agent takes %s, which the script refuses", m)
		}
	}
}
