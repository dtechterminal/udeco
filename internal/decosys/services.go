package decosys

import (
	"path"
	"slices"
)

// target is one TP-Link service (or group) in the STOP set of services.md,
// with the verifier's corrections applied.
type target struct {
	// init is the /etc/init.d script, which is also the procd service name.
	init string
	// procs are the program basenames whose presence means the target runs:
	// argv[0], or the script path when argv[0] is a shell (sync-check, radar
	// and the nrd helpers may be shell scripts).
	procs []string
	// match optionally narrows procs (e.g. the two uhttpd instances).
	match func(argv []string) bool
	// procd marks services run by procd: if the init script is missing, the
	// fallback is 'ubus call service delete' rather than a kill, so procd
	// does not respawn the process.
	procd bool
	// kill means there is no usable init script (no stop, or none at all):
	// the daemon is sent SIGTERM by PID. Nothing respawns these except a
	// TP-Link Wi-Fi rebuild, whose callers are stopped first.
	kill bool
	// killRest also SIGTERMs whatever matching processes are still listed
	// after the init stop (dropbear sessions forked by the :20001 listener,
	// which procd does not track).
	killRest bool
	// stopArgs replaces the default "stop" argument.
	stopArgs []string
	// startArgs is what Restore runs; nil means "start". Kill targets are
	// never restarted.
	startArgs []string
	// noRestore keeps Restore from starting the target again (a root shell
	// listener is not worth handing back).
	noRestore bool
	// why is logged with the step.
	why string
}

// The stop lists (phaseFirst, phaseRestarters, phaseDaemons, phaseKills
// and triggerServices) are in services_stock.go. udeco firmware builds
// (build tag udecofw, docs/deco/firmware-design.md §4) have their own
// (services_udecofw.go): only the TP-Link daemons a phase-1 image still
// carries that change the radios, the clients or the LED, every one
// noRestore, so Restore starts nothing.

// allTargets lists every stop target in execution order.
func allTargets() []target {
	return slices.Concat(phaseFirst, phaseRestarters, phaseDaemons, phaseKills)
}

// matches reports whether a process belongs to the target. A script run by
// a shell matches by the script's name (program).
func (t target) matches(argv []string) bool {
	argv = program(argv)
	if len(argv) == 0 || !slices.Contains(t.procs, path.Base(argv[0])) {
		return false
	}
	return t.match == nil || t.match(argv)
}

func hasArg(a string) func([]string) bool {
	return func(argv []string) bool { return slices.Contains(argv[1:], a) }
}

func not(f func([]string) bool) func([]string) bool {
	return func(argv []string) bool { return !f(argv) }
}

func argv0(p string) func([]string) bool {
	return func(argv []string) bool { return argv[0] == p }
}
