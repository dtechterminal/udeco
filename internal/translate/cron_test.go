// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"strings"
	"testing"
)

// The controller's nightly dfs-reset cron job (a U6 Pro's syswrapper.sh
// dfs-reset) is carried as Intent.DFSReset; other cron jobs are noted.
func TestIntentDFSReset(t *testing.T) {
	base := "cron.status=enabled\ncron.1.status=enabled\ncron.1.user=admin\ncron.1.job.1.status=enabled\n"
	for _, c := range []struct {
		cfg  string
		want *DailyTime
		note string
	}{
		{"", nil, ""},
		{base + "cron.1.job.1.schedule=0 2 * * *\ncron.1.job.1.cmd=/usr/etc/syswrapper.sh dfs-reset\n", &DailyTime{2, 0}, ""},
		{base + "cron.1.job.1.schedule=30 3 * * *\ncron.1.job.1.cmd=syswrapper.sh dfs-reset\n", &DailyTime{3, 30}, ""},
		{base + "cron.1.job.1.schedule=*/5 * * * *\ncron.1.job.1.cmd=syswrapper.sh dfs-reset\n", &DailyTime{2, 0}, "schedule"},
		{strings.Replace(base, "job.1.status=enabled", "job.1.status=disabled", 1) + "cron.1.job.1.schedule=0 2 * * *\ncron.1.job.1.cmd=syswrapper.sh dfs-reset\n", nil, ""},
		{base + "cron.1.job.1.schedule=0 4 * * *\ncron.1.job.1.cmd=reboot\n", nil, "cron.1.job.1"},
	} {
		in, notes := IntentFromCfg(c.cfg)
		got := in.DFSReset
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%q: DFSReset %+v, want %+v", c.cfg, got, c.want)
		}
		all := strings.Join(notes, "\n")
		if c.note != "" && !strings.Contains(all, c.note) {
			t.Errorf("%q: notes %q, want %q", c.cfg, notes, c.note)
		}
		if strings.Contains(all, "cron.*: section not recognised") {
			t.Errorf("%q: %q", c.cfg, notes)
		}
	}
}

// The controller's nightly 11k-scan job (sent with every 802.11k WLAN, as
// on the D Tech Terminal site: "0 4 * * *") is carried as
// Intent.ElevenKScan, next to dfs-reset, and no longer noted as not run.
func TestIntentElevenKScan(t *testing.T) {
	cfg := "cron.status=enabled\ncron.1.status=enabled\ncron.1.user=v3qcsDiR\n" +
		"cron.1.job.1.status=enabled\ncron.1.job.1.schedule=0 4 * * *\ncron.1.job.1.cmd=syswrapper.sh 11k-scan\n" +
		"cron.1.job.2.status=enabled\ncron.1.job.2.schedule=0 2 * * *\ncron.1.job.2.cmd=syswrapper.sh dfs-reset\n"
	in, notes := IntentFromCfg(cfg)
	if in.ElevenKScan == nil || *in.ElevenKScan != (DailyTime{4, 0}) || in.DFSReset == nil || *in.DFSReset != (DailyTime{2, 0}) {
		t.Fatalf("11k-scan %+v dfs-reset %+v", in.ElevenKScan, in.DFSReset)
	}
	if all := strings.Join(notes, "\n"); strings.Contains(all, "11k-scan") {
		t.Errorf("11k-scan still noted: %q", notes)
	}
	in, notes = IntentFromCfg(strings.Replace(cfg, "0 4 * * *", "*/30 * * * *", 1))
	if in.ElevenKScan == nil || *in.ElevenKScan != (DailyTime{4, 0}) || !strings.Contains(strings.Join(notes, "\n"), "11k-scan schedule") {
		t.Errorf("odd schedule: %+v %q", in.ElevenKScan, notes)
	}
}

// radio.N.blklst: the channels the controller keeps the radio's automatic
// channel off.
func TestIntentBlockedChannels(t *testing.T) {
	cfg := "radio.1.phyname=wifi0\nradio.1.ieee_mode=11nght20\nradio.1.blklst=12,13\n" +
		"radio.2.phyname=wifi1\nradio.2.ieee_mode=11naht80\nradio.2.blklst=52 56 bogus\n"
	in, notes := IntentFromCfg(cfg)
	if got := in.Radios["ng"].Blocked; len(got) != 2 || got[0] != 12 || got[1] != 13 {
		t.Errorf("ng blocked %v", got)
	}
	if got := in.Radios["na"].Blocked; len(got) != 2 || got[0] != 52 || got[1] != 56 {
		t.Errorf("na blocked %v", got)
	}
	for _, n := range notes {
		if strings.Contains(n, "blklst") && !strings.Contains(n, "bogus") {
			t.Errorf("note %q", n)
		}
	}
}
