package decosys

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/unit"
)

// The reset button (audit B4, R11). procd's hotplug.json runs
// /etc/rc.button/reset for every button event (pressed and released, with
// BUTTON and SEEN, milliseconds, in the environment). TP-Link's script
// factory-resets on ACTION=pressed, with no hold time, and only once
// /tmp/done_boot exists: one brush of the button wipes the takeover, and a
// boot that stalls before S99 (a launcher that never returned to S45, so
// no wanDetection and no done_boot) leaves the button dead.
//
// The wrapper, reset.sh, is the one source of the handler: embedded here,
// shipped by deploy/deco-ap.sh as /tp_data/udeco/reset.sh and installed by
// the launcher at every boot ("reset.sh install"), by the agent's phase 1
// (InstallResetButton) and by every Enforce (buttonStep), each the same
// way. It decides from the hold time alone, never from done_boot, the
// agent or /tp_data: a hold of resetHoldMS or more removes udeco from the
// unit and then runs TP-Link's saved script with ACTION=pressed (its
// factory reset, with done_boot made for it); a shorter press asks for the
// break-glass SSH (/tmp/udeco/rescue-open). /etc is a ramfs, so a reboot
// brings TP-Link's script back until the next install.

// SyslogTag is the tag of the agent's lines in the unit's syslog: its own
// log (cmd/udeco-ap setupLog) and what the reset wrapper logs with
// logger (its TAG). The Deco's launcher (the LAUNCH template in
// deploy/deco-ap.sh) logs with logger under it too (the script's TAG);
// cmd/udeco-ap's TestDeployLauncherTags holds the script to it.
const SyslogTag = "udeco-ap"

// resetScript is internal/decosys/reset.sh.
//
//go:embed reset.sh
var resetScript []byte

const (
	// resetMarker identifies any udeco-ap wrapper (an older agent's too),
	// so a wrapper is never saved as TP-Link's script.
	resetMarker = "udeco-ap reset wrapper"
	resetButton = "/etc/rc.button/reset"
	// resetBackup is where TP-Link's script is saved (reset.sh BACKUP).
	resetBackup = unit.RunDir + "/reset.tplink"
	// resetHoldMS is the hold that removes udeco and factory-resets
	// (reset.sh RESET_HOLD_MS); the kernel's SEEN is milliseconds too.
	resetHoldMS = 5000
	// resetTmp is the temporary file the handler is renamed from, beside
	// it (no button is named that).
	resetTmp = "/etc/rc.button/.reset.udeco-tmp"
)

// resetNeeded reports whether the handler under root is not the wrapper,
// where there is a button directory to put it in. Never on udeco firmware,
// whose image carries its own handler (manageResetButton).
func resetNeeded(root string) bool {
	if !manageResetButton {
		return false
	}
	if fi, err := os.Stat(filepath.Join(root, filepath.Dir(resetButton))); err != nil || !fi.IsDir() {
		return false
	}
	cur, err := os.ReadFile(filepath.Join(root, resetButton))
	return err != nil || !bytes.Equal(cur, resetScript)
}

// InstallResetButton puts the wrapper in place as root's
// /etc/rc.button/reset, as "reset.sh install" does: whatever is there is
// saved as TP-Link's script first unless it is a udeco wrapper (an older
// agent's, or the launcher's install of another build). It reports
// whether it changed the handler; a unit without /etc/rc.button is left
// alone. The agent calls it in phase 1, before the boot gate, so the
// button works whatever the boot does next.
func InstallResetButton(root string) (bool, error) {
	if !resetNeeded(root) {
		return false, nil
	}
	p := filepath.Join(root, resetButton)
	cur, err := os.ReadFile(p)
	switch {
	case err == nil && !bytes.Contains(cur, []byte(resetMarker)):
		b := filepath.Join(root, resetBackup)
		if err := os.MkdirAll(filepath.Dir(b), 0o700); err != nil {
			return false, err
		}
		if err := atomicfile.Write(b, b+".tmp", cur, 0o755); err != nil {
			return false, err
		}
		if err := os.Chmod(b, 0o755); err != nil {
			return false, err
		}
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	if err := atomicfile.Write(p, filepath.Join(root, resetTmp), resetScript, 0o755); err != nil {
		return false, err
	}
	return true, os.Chmod(p, 0o755)
}

// buttonStep returns the step that (re-)installs the wrapper, or nil when
// it is in place or there is no button directory.
func (m *Manager) buttonStep() *Step {
	if !resetNeeded(m.o.Root) {
		return nil
	}
	return &Step{Kind: KindButton, Target: resetButton,
		Reason: fmt.Sprintf("a %d ms hold removes udeco, then TP-Link's factory reset (TP-Link's resets on a press, after the boot only)", resetHoldMS),
		do: func(context.Context) error {
			_, err := InstallResetButton(m.o.Root)
			return err
		}}
}

// restoreButton is the reset button's part of Restore: nothing. The
// wrapper stays after a hand-back, so the button keeps working whatever
// the boot does, and a long hold still removes udeco before it runs
// TP-Link's factory reset (TP-Link's own script would leave udeco on
// flash); a reboot brings TP-Link's script back.
func (m *Manager) restoreButton() error {
	if resetNeeded(m.o.Root) {
		return nil
	}
	m.o.Logf("decosys: %s keeps the udeco wrapper (a %d ms hold: udeco removed, then TP-Link's factory reset)", resetButton, resetHoldMS)
	return nil
}
