// SPDX-License-Identifier: GPL-2.0-or-later

// Package atomicfile replaces a file through a temporary file beside it
// and a rename, so a reader (or a restart after a power cut) finds the old
// content or the new, never half of one. It is the one copy of that
// sequence for the state files of the agents and daemons; it imports
// nothing from this module.
//
// The temporary file is fsynced before the rename and its directory after
// it: on UBIFS (the Garage's /flash2) a power cut soon after a rename that
// was not preceded by an fsync left the renamed file with zero bytes.
//
// Three writers keep their own sequence, each for what Write does not do:
// internal/bcmwifi's writeFileAtomic (a random temporary name, the
// directory made, the mode set on the open file), internal/decosys'
// writeRaw (the temporary file in the state directory, not beside the
// target) and cmd/udeco-ap's replaceKeepMode (the target's mode put on the
// temporary file before the rename). TestRenameSites lists them; the two
// that may write to flash (bcmwifi, replaceKeepMode) sync with SyncFile
// and SyncDir too, decosys writes only ramfs.
package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Write replaces path with data: it writes tmpPath (opened as os.WriteFile
// does, so perm is used only when tmpPath does not exist yet, less the
// umask), fsyncs it, renames it to path and fsyncs path's directory.
// tmpPath must be on path's filesystem; every caller passes the name it has
// always used there ("<path>.tmp", "<path>.udeco", "<path>.new"), so no
// file on a unit's flash is named differently.
//
// When the write, its sync or the rename fails, tmpPath is removed, path is
// what it was and the error is the one that failed. The directory sync is
// best effort (its error is ignored: the new content is in place). Write
// makes no directory and changes no mode: a caller that needs one of those
// does it around the call.
func Write(path, tmpPath string, data []byte, perm os.FileMode) error {
	err := writeSynced(tmpPath, data, perm)
	if err == nil {
		err = os.Rename(tmpPath, path)
	}
	if err != nil {
		os.Remove(tmpPath)
		return err
	}
	SyncDir(filepath.Dir(path))
	return nil
}

// writeSynced is os.WriteFile plus an fsync before the close.
func writeSynced(name string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = syncErr(f.Sync())
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// SyncFile fsyncs the file name (for the writers with their own sequence:
// call it before the rename). A filesystem that cannot sync (EINVAL,
// ENOTSUP) is not an error.
func SyncFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	err = syncErr(f.Sync())
	f.Close()
	return err
}

// SyncDir fsyncs the directory dir, so a rename into it survives a power
// cut. It is best effort: callers may ignore the error, and a filesystem
// that cannot sync a directory (EINVAL, ENOTSUP) returns nil.
func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = syncErr(f.Sync())
	f.Close()
	return err
}

// syncErr drops the errors of a file or filesystem that has nothing to
// sync.
func syncErr(err error) error {
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, errors.ErrUnsupported) {
		return nil
	}
	return err
}
