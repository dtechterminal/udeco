// SPDX-License-Identifier: GPL-2.0-or-later

package translate

import (
	"sort"
	"strconv"
	"strings"
)

// DailyTime is a time of day (local).
type DailyTime struct{ Hour, Minute int }

// intentCron finds the controller's cron jobs the agent runs (cron.N.job.M,
// cmd and schedule as sent to a U6 Pro):
//   - "syswrapper.sh dfs-reset" ("0 2 * * *"): the 5 GHz radio goes back to
//     the controller's DFS channel it left for radar (internal/bcmwifi
//     dfs.go);
//   - "syswrapper.sh 11k-scan" ("0 4 * * *"): the 802.11k neighbour scan,
//     run as a full rotation of the agent's off-channel listen
//     (cmd/udeco-ap offscan.go).
//
// Other cron jobs are noted, not run.
func intentCron(cfg Cfg, nb *noteList) (dfsReset, elevenK *DailyTime) {
	if cfg["cron.status"] == "disabled" {
		return nil, nil
	}
	var jobs []string
	for k := range cfg {
		if strings.HasPrefix(k, "cron.") && strings.HasSuffix(k, ".cmd") && strings.Contains(k, ".job.") {
			jobs = append(jobs, strings.TrimSuffix(k, ".cmd"))
		}
	}
	sort.Strings(jobs)
	for _, j := range jobs {
		n, _, _ := strings.Cut(strings.TrimPrefix(j, "cron."), ".")
		if cfg["cron."+n+".status"] == "disabled" || cfg[j+".status"] == "disabled" {
			continue
		}
		cmd := cfg[j+".cmd"]
		var name string
		var def DailyTime
		var out **DailyTime
		switch {
		case strings.Contains(cmd, "dfs-reset"):
			name, def, out = "dfs-reset", DailyTime{2, 0}, &dfsReset
		case strings.Contains(cmd, "11k-scan"):
			name, def, out = "11k-scan", DailyTime{4, 0}, &elevenK
		default:
			nb.addf("%s: cron job %q not run", j, cmd)
			continue
		}
		t, ok := dailyAt(cfg[j+".schedule"])
		if !ok {
			nb.addf("%s: %s schedule %q is not a daily time: run at %02d:%02d", j, name, cfg[j+".schedule"], def.Hour, def.Minute)
			t = def
		}
		*out = &t
	}
	return dfsReset, elevenK
}

// dailyAt reads a crontab schedule "M H * * *".
func dailyAt(s string) (DailyTime, bool) {
	f := strings.Fields(s)
	if len(f) != 5 || f[2] != "*" || f[3] != "*" || f[4] != "*" {
		return DailyTime{}, false
	}
	m, err1 := strconv.Atoi(f[0])
	h, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || m < 0 || m > 59 || h < 0 || h > 23 {
		return DailyTime{}, false
	}
	return DailyTime{h, m}, true
}
