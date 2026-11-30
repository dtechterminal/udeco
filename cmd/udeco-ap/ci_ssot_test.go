// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/repotest"
)

const ciWorkflow = ".github/workflows/build.yml"

// ciDevice is one entry of the build matrix in ciWorkflow.
type ciDevice struct{ device, script, out string }

// ciDevices reads the build matrix's include entries ("- device:" starts
// one; "script:" and "out:" belong to the entry above them).
func ciDevices(t *testing.T) []ciDevice {
	t.Helper()
	var ds []ciDevice
	for _, line := range strings.Split(repotest.Read(t, ciWorkflow), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.TrimSpace(v)
		switch {
		case !ok:
		case k == "- device":
			ds = append(ds, ciDevice{device: v})
		case len(ds) > 0 && k == "script":
			ds[len(ds)-1].script = v
		case len(ds) > 0 && k == "out":
			ds[len(ds)-1].out = v
		}
	}
	if len(ds) == 0 {
		t.Fatalf("%s: no build matrix entries (- device:)", ciWorkflow)
	}
	return ds
}

// Every device deploy script (deploy/*-ap.sh) has its own CI build, and
// every CI build runs a deploy script's --build-only and uploads that
// script's OUT, so the CI binary is the one a deploy ships.
func TestCIBuildsEveryDevice(t *testing.T) {
	root := repotest.Root(t)
	scripts, err := filepath.Glob(filepath.Join(root, "deploy", "*-ap.sh"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("no deploy/*-ap.sh: %v", err)
	}
	ds := ciDevices(t)
	seen := map[string]bool{}
	for _, d := range ds {
		if d.device == "" || d.script == "" || d.out == "" {
			t.Errorf("%s: matrix entry %+v needs device, script and out", ciWorkflow, d)
			continue
		}
		if seen[d.device] {
			t.Errorf("%s: device %s listed twice", ciWorkflow, d.device)
		}
		seen[d.device] = true
		if _, err := os.Stat(filepath.Join(root, d.script)); err != nil {
			t.Errorf("%s: device %s builds with %s, which does not exist", ciWorkflow, d.device, d.script)
			continue
		}
		text := repotest.Read(t, d.script)
		if !strings.Contains(text, "--build-only)") {
			t.Errorf("%s has no --build-only option for the CI build of %s", d.script, d.device)
		}
		if out := repotest.ShellVar(t, text, "OUT"); out != d.out {
			t.Errorf("%s: device %s uploads %s, but %s builds OUT=%s", ciWorkflow, d.device, d.out, d.script, out)
		}
	}
	for _, s := range scripts {
		rel := filepath.ToSlash(strings.TrimPrefix(s, root+string(filepath.Separator)))
		if !slices.ContainsFunc(ds, func(d ciDevice) bool { return d.script == rel }) {
			t.Errorf("%s is a device deploy script with no build in %s: add a matrix entry for it", rel, ciWorkflow)
		}
	}
}

// The newest CHANGELOG.md section is one .github/release-notes.sh prints,
// and its downloads name the asset the release job makes of every CI build:
// udeco-ap-<device>-<the deploy script's OUT name less "udeco-ap-">.
func TestChangelogNamesEveryRelease(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	head := regexp.MustCompile(`(?m)^## (v\d+\.\d+\.\d+) \(\d{4}-\d{2}-\d{2}\)$`).FindStringSubmatch(repotest.Read(t, "CHANGELOG.md"))
	if head == nil {
		t.Fatal(`CHANGELOG.md has no "## vX.Y.Z (YYYY-MM-DD)" section`)
	}
	out, err := exec.Command(sh, filepath.Join(repotest.Root(t), ".github/release-notes.sh"), head[1]).Output()
	if err != nil {
		t.Fatalf("release-notes.sh %s: %v", head[1], err)
	}
	notes := string(out)
	for _, d := range ciDevices(t) {
		asset := "udeco-ap-" + d.device + "-" + strings.TrimPrefix(filepath.Base(d.out), "udeco-ap-")
		if !strings.Contains(notes, "`"+asset+"`") {
			t.Errorf("CHANGELOG.md %s does not list the release asset %s", head[1], asset)
		}
	}
	if _, err := exec.Command(sh, filepath.Join(repotest.Root(t), ".github/release-notes.sh"), "v0.0.0-none").Output(); err == nil {
		t.Error("release-notes.sh printed notes for a tag with no section")
	}
}

// ciJob is the text of one job of ciWorkflow: its "  name:" line and every
// line under it up to the next job.
func ciJob(t *testing.T, name string) string {
	t.Helper()
	var job []string
	in := false
	for _, line := range strings.Split(repotest.Read(t, ciWorkflow), "\n") {
		top := strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasSuffix(line, ":")
		switch {
		case top && strings.TrimSpace(line) == name+":":
			in = true
		case top || (line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#")):
			in = false
		}
		if in {
			job = append(job, line)
		}
	}
	if len(job) == 0 {
		t.Fatalf("%s: no job %q", ciWorkflow, name)
	}
	return strings.Join(job, "\n")
}

// ciRun is the "run: |" block of the step named step in job, unindented.
func ciRun(t *testing.T, job, step string) string {
	t.Helper()
	lines := strings.Split(job, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) != "- name: "+step {
			continue
		}
		for j := i + 1; j < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[j]), "- "); j++ {
			if strings.TrimSpace(lines[j]) != "run: |" {
				continue
			}
			var body []string
			indent := ""
			for _, l := range lines[j+1:] {
				if indent == "" {
					indent = l[:len(l)-len(strings.TrimLeft(l, " "))]
				}
				if l != "" && !strings.HasPrefix(l, indent) {
					break
				}
				body = append(body, strings.TrimPrefix(l, indent))
			}
			return strings.Join(body, "\n") + "\n"
		}
	}
	t.Fatalf("%s: no step %q with a run: | block", ciWorkflow, step)
	return ""
}

// The test job, which every other job needs, runs every test suite the
// repository has: both builds of the Go code (the udeco firmware's,
// -tags udecofw, has tests the default build never compiles) and the
// image tool's and the overlay's Python tests. Dropping one would let a
// tag build, sign and publish an image that suite never checked.
func TestCIRunsEveryTestSuite(t *testing.T) {
	job := ciJob(t, "test")
	for _, step := range []string{
		"run: go vet ./...",
		"run: go test ./...",
		"run: go vet -tags udecofw ./...",
		"run: go test -tags udecofw ./...",
		"run: python3 -I -B -m unittest discover -v -s tools/deco-fw -p 'test_*.py'",
		"sudo apt-get install -y -q squashfs-tools", // or the squashfs round trips skip
	} {
		if !strings.Contains(job, step) {
			t.Errorf("%s: the test job has no %q", ciWorkflow, step)
		}
	}
	for _, name := range []string{"build", "modules", "rrbshim", "firmware"} {
		needs := regexp.MustCompile(`(?m)^    needs: (.*)$`).FindStringSubmatch(ciJob(t, name))
		if needs == nil || !regexp.MustCompile(`\btest\b`).MatchString(needs[1]) {
			t.Errorf("%s: job %s does not need test", ciWorkflow, name)
		}
	}
}

// The firmware job's version for a build that is not a tag sorts above the
// last tag and below every release that can follow it (fwbundle Compare,
// the order the units' updater goes by), so a unit on a dev image is never
// offered an older release and never takes itself for newer than the next
// one. Runs the step's own script, with a fake git. A local image build
// (tools/deco-fw ci-build.sh or build.sh with no --version) takes its
// version from the same dev-version.sh, numbered by the commits since the
// tag: git describe's, their default before, sorted wrongly both ways.
func TestCIDevVersionOrder(t *testing.T) {
	sh, err := exec.LookPath("bash") // GitHub's run: shell
	if err != nil {
		if sh, err = exec.LookPath("sh"); err != nil {
			t.Skip("no bash or sh")
		}
	}
	root := repotest.Root(t)
	script := ciRun(t, ciJob(t, "firmware"), "version")
	bin := t.TempDir()
	// FAKE_NOGIT: not a checkout (every command fails); FAKE_SHALLOW: a
	// shallow clone; FAKE_DIRTY: uncommitted changes
	git := `#!/bin/sh
[ -z "$FAKE_NOGIT" ] || exit 128
case $1 in
rev-parse) [ "$2" != --is-shallow-repository ] || echo "${FAKE_SHALLOW:-false}" ;;
describe) [ -n "$FAKE_TAG" ] || exit 128; echo "$FAKE_TAG" ;;
rev-list) echo 3 ;;
diff) [ -z "$FAKE_DIRTY" ] ;;
log) echo 2026-11-30T00:00:00Z ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(git), 0o755); err != nil {
		t.Fatal(err)
	}
	env := func(tag string, more ...string) []string {
		return append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_TAG="+tag), more...)
	}
	parse := func(what, tag, v string) string {
		t.Helper()
		if _, err := fwbundle.ParseVersion(v); err != nil {
			t.Fatalf("%s (tag %q): %v", what, tag, err)
		}
		return v
	}
	version := func(ref, refType, tag string) string {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.Command(sh, "-e", "-c", script)
		cmd.Dir = root // a step runs in the checkout
		cmd.Env = env(tag, "GITHUB_OUTPUT="+out, "GITHUB_REF_TYPE="+refType, "GITHUB_REF_NAME="+ref, "GITHUB_RUN_NUMBER=57")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("version step (tag %q): %v\n%s", tag, err, b)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "version="); ok {
				return parse("version step", tag, v)
			}
		}
		t.Fatalf("version step (tag %q) wrote no version=: %q", tag, b)
		return ""
	}
	// local: dev-version.sh as ci-build.sh and build.sh run it
	devVersion := func(tag string, more ...string) (string, error) {
		cmd := exec.Command(sh, "tools/deco-fw/dev-version.sh")
		cmd.Dir = root
		cmd.Env = env(tag, more...)
		b, err := cmd.Output()
		return strings.TrimSpace(string(b)), err
	}
	local := func(tag string, more ...string) string {
		t.Helper()
		v, err := devVersion(tag, more...)
		if err != nil {
			t.Fatalf("dev-version.sh (tag %q, %q): %v", tag, more, err)
		}
		return parse("dev-version.sh", tag, v)
	}
	if v := version("v0.3.9-rc.4", "tag", "v0.3.9-rc.3"); v != "v0.3.9-rc.4" {
		t.Errorf("a tag's version is %s, want the tag v0.3.9-rc.4", v)
	}
	for _, c := range []struct {
		last  string // the last tag ("" none)
		below []string
		above []string
	}{
		{"v0.3.9-rc.3", []string{"v0.3.9-rc.3", "v0.3.8"}, []string{"v0.3.9-rc.4", "v0.3.9-rc.10", "v0.3.9", "v0.4.0"}},
		{"v0.3.9", []string{"v0.3.9", "v0.3.9-rc.4"}, []string{"v0.3.10-rc.1", "v0.3.10-alpha", "v0.3.10", "v0.4.0"}},
		{"", []string{"v0.0.0"}, []string{"v0.0.1-rc.1", "v0.0.1", "v0.1.0"}},
	} {
		for _, dev := range []string{version("deco", "branch", c.last), local(c.last)} {
			for _, w := range c.below {
				if n, err := fwbundle.CompareVersions(dev, w); err != nil || n <= 0 {
					t.Errorf("after tag %q the dev build %s does not sort above %s (%d, %v)", c.last, dev, w, n, err)
				}
			}
			for _, w := range c.above {
				if n, err := fwbundle.CompareVersions(dev, w); err != nil || n >= 0 {
					t.Errorf("after tag %q the dev build %s does not sort below %s (%d, %v)", c.last, dev, w, n, err)
				}
			}
		}
	}
	if v := local("v0.3.9-rc.3"); v != "v0.3.9-rc.3.dev.3" {
		t.Errorf("a local build 3 commits after v0.3.9-rc.3 is %s, want v0.3.9-rc.3.dev.3", v)
	}
	// uncommitted changes: not the commit's build, still below the next tag
	dirty := local("v0.3.9-rc.3", "FAKE_DIRTY=1")
	if dirty != "v0.3.9-rc.3.dev.3.dirty" {
		t.Errorf("a local build from a dirty tree is %s, want v0.3.9-rc.3.dev.3.dirty", dirty)
	}
	if n, err := fwbundle.CompareVersions(dirty, "v0.3.9-rc.3.dev.3"); err != nil || n <= 0 {
		t.Errorf("%s does not sort above the clean v0.3.9-rc.3.dev.3 (%d, %v)", dirty, n, err)
	}
	if n, err := fwbundle.CompareVersions(dirty, "v0.3.9-rc.4"); err != nil || n >= 0 {
		t.Errorf("%s does not sort below v0.3.9-rc.4 (%d, %v)", dirty, n, err)
	}
	if v := local("", "FAKE_SHALLOW=false"); v != "v0.0.1-0.dev.3" {
		t.Errorf("a full clone with no tag yet is %s, want v0.0.1-0.dev.3", v)
	}
	// no tag to be had there: v0.0.1-0.dev.N would sort below every
	// release, so a unit on it would be offered each as an upgrade
	for _, more := range [][]string{{"FAKE_NOGIT=1"}, {"FAKE_SHALLOW=true"}} {
		if v, err := devVersion("", more...); err == nil {
			t.Errorf("dev-version.sh with %q (a tarball, a shallow clone): %s, want a failure", more, v)
		}
	}
	if v, err := devVersion("v0.3.9-rc.3", "FAKE_SHALLOW=true"); err != nil || v != "v0.3.9-rc.3.dev.3" {
		t.Errorf("a shallow clone with the tag in reach: %q, %v; want v0.3.9-rc.3.dev.3", v, err)
	}
	// with no --version, the image scripts take dev-version.sh's
	def := regexp.MustCompile(`(?m)^\[ -n "\$version" \] \|\| version=\$\((cd "\$REPO" && )?sh "\$HERE/dev-version\.sh"`)
	for _, f := range []string{"tools/deco-fw/ci-build.sh", "tools/deco-fw/build.sh"} {
		if !def.MatchString(repotest.Read(t, f)) {
			t.Errorf("%s: with no --version, the version is not tools/deco-fw/dev-version.sh's", f)
		}
	}
}
