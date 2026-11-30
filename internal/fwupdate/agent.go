// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// The files of an agent update on a unit kept on stock firmware, in the
// agent's directory (/tp_data/udeco). The agent and its md5 are the
// deploy's ($GZ and $SUM of deploy/deco-ap.sh); the rest is shared with
// the launcher that script writes, which does the swap and the rollback
// (cmd/udeco-ap TestUpdateLauncher* hold the two to these names):
//
//   - AgentInstaller stages udeco-ap.gz.new and udeco-ap.md5.new, then
//     writes update-ready ("version vX.Y.Z") last; the agent then exits;
//   - the launcher, with no agent running, keeps the running agent as
//     udeco-ap.gz.prev (or leaves the plain udeco-ap where it is) and
//     udeco-ap.md5.prev, renames the .new files into place, removes
//     update-ready and writes update-trial ("version vX.Y.Z", "prev gz"
//     or "prev bin") and update-trial.starts (each start it makes counts);
//   - the new agent removes update-trial at its first reply that decodes
//     with the device key (Commit);
//   - otherwise the launcher rolls back to the previous agent when
//     TrialWindow of this boot has passed or a start beyond TrialStarts is
//     due, and writes the version to update-failed, which no check offers
//     again.
const (
	AgentGzFile     = "udeco-ap.gz"
	AgentSumFile    = "udeco-ap.md5"
	NewSuffix       = ".new"
	PrevSuffix      = ".prev"
	ReadyFile       = "update-ready"
	TrialFile       = "update-trial"
	TrialStartsFile = "update-trial.starts"
	FailedFile      = "update-failed"

	// TrialWindow: how long a new agent has (of one boot, from the
	// launcher's first look at the trial) to get a reply under the device
	// key; the launcher's 600.
	TrialWindow = 10 * time.Minute
	// TrialStarts: the starts a trial may have; the launcher rolls back
	// instead of making one more.
	TrialStarts = 3
)

// ErrNoSpace: the agent's directory cannot take the staged agent.
var ErrNoSpace = errors.New("fwupdate: not enough free space on flash")

// AgentInstaller stages a verified agent gzip for the launcher.
type AgentInstaller struct {
	Dir string // the agent's directory
	// FreeSpace is the bytes Dir's filesystem has free (nil: FreeSpace).
	FreeSpace func(dir string) (int64, error)
	// MinFree is what must stay free after the staging (deploy/deco-ap.sh
	// MIN_FREE_KB, 1 MiB).
	MinFree int64
}

func (ai *AgentInstaller) p(name string) string { return filepath.Join(ai.Dir, name) }

// Install stages the agent at path (held to m already) and asks for the
// restart that lets the launcher swap it in. It is resumable: the same
// version staged already and intact is taken as it is; anything half
// written is written again, and update-ready comes last.
func (ai *AgentInstaller) Install(ctx context.Context, m *fwbundle.Manifest, path string) (Result, error) {
	if m.Kind != fwbundle.KindAgent || m.Binary == nil {
		return refused(m.Version, fmt.Errorf("%w: %s is not an agent bundle", fwbundle.ErrKind, m.Image.Name))
	}
	if t, _ := ReadTrial(ai.Dir); t != nil {
		return refused(m.Version, fmt.Errorf("%w: the trial of %s has not had a reply under the device key yet", ErrBusy, t.Version))
	}
	gzNew, sumNew, ready := ai.p(AgentGzFile+NewSuffix), ai.p(AgentSumFile+NewSuffix), ai.p(ReadyFile)
	ok := Result{State: StateInstalled, Version: m.Version, Path: gzNew, Restart: true,
		Msg: fmt.Sprintf("update %s staged: the agent restarts, the launcher swaps it in and keeps the previous agent for a rollback", m.Version)}
	if v, _ := readVersionFile(ready); v == m.Version && m.CheckFile(gzNew) == nil && sumIs(sumNew, m.Binary.MD5) {
		return ok, nil
	}
	gz, err := os.ReadFile(path)
	if err != nil {
		return refused(m.Version, err)
	}
	free := ai.FreeSpace
	if free == nil {
		free = FreeSpace
	}
	need := m.Image.Size + 3*4096 + ai.MinFree
	have := func() int64 {
		n, err := free(ai.Dir)
		if err != nil {
			return -1
		}
		if st, err := os.Stat(gzNew); err == nil {
			n += st.Size() // overwritten below
		}
		return n
	}
	if have() < need {
		// an earlier update's previous agent (its trial committed: there
		// is none now) is the only thing that may go
		os.Remove(ai.p(AgentGzFile + PrevSuffix))
		os.Remove(ai.p(AgentSumFile + PrevSuffix))
		if h := have(); h < need {
			return refused(m.Version, fmt.Errorf("%w: %d kB free in %s, %d kB needed", ErrNoSpace, h>>10, ai.Dir, need>>10))
		}
	}
	// no ready marker beside half-written files
	if err := os.Remove(ready); err != nil && !errors.Is(err, os.ErrNotExist) {
		return refused(m.Version, err)
	}
	if err := atomicfile.Write(gzNew, gzNew+".tmp", gz, 0o600); err != nil {
		return refused(m.Version, err)
	}
	if err := atomicfile.Write(sumNew, sumNew+".tmp", []byte(m.Binary.MD5+"\n"), 0o600); err != nil {
		return refused(m.Version, err)
	}
	if err := m.CheckContents(gzNew); err != nil { // what is on flash now
		os.Remove(gzNew)
		os.Remove(sumNew)
		return refused(m.Version, err)
	}
	if err := atomicfile.Write(ready, ready+".tmp", []byte("version "+m.Version+"\n"), 0o600); err != nil {
		return refused(m.Version, err)
	}
	return ok, nil
}

func sumIs(path, md5 string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(b)) == md5
}

// readVersionFile is the "version" line of an update file.
func readVersionFile(path string) (string, error) {
	t, err := readKV(path)
	if err != nil {
		return "", err
	}
	return t["version"], nil
}

func readKV(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), " "); ok {
			kv[k] = strings.TrimSpace(v)
		}
	}
	return kv, nil
}

// Trial is an agent update the launcher swapped in and nothing has
// committed yet.
type Trial struct {
	Version string
	Prev    string // "gz" or "bin": what the launcher rolls back to
}

// ReadTrial is dir's trial (nil: none).
func ReadTrial(dir string) (*Trial, error) {
	kv, err := readKV(filepath.Join(dir, TrialFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &Trial{Version: kv["version"], Prev: kv["prev"]}, nil
}

// Staged reports whether an agent is staged for the launcher (update-ready).
func Staged(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ReadyFile))
	return err == nil
}

// Commit ends a trial of the running version: its first reply under the
// device key came. It reports whether there was such a trial. A trial of
// another version (the launcher put the previous agent back meanwhile) is
// left to the launcher.
func Commit(dir, running string) (*Trial, error) {
	t, err := ReadTrial(dir)
	if t == nil || err != nil {
		return nil, err
	}
	if c, err := fwbundle.CompareVersions(t.Version, running); err != nil || c != 0 {
		return nil, nil
	}
	if err := os.Remove(filepath.Join(dir, TrialFile)); err != nil {
		return nil, err
	}
	os.Remove(filepath.Join(dir, TrialStartsFile))
	atomicfile.SyncDir(dir)
	return t, nil
}

// FailedVersion is the version a trial rolled back on this unit ("" none).
func FailedVersion(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, FailedFile))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if _, err := fwbundle.ParseVersion(v); err != nil {
		return ""
	}
	return v
}
