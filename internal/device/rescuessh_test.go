// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func rescueKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startRescue is a rescue server on loopback with keys, its shell /bin/sh.
func startRescue(t *testing.T, keys ...ssh.PublicKey) (*RescueSSH, *logBufT) {
	t.Helper()
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf,
		Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir(), AuthTimeout: 5 * time.Second}}
	r.SetKeys(keys)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, lb
}

type logBufT struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBufT) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logBufT) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func rescueDial(addr net.Addr, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{User: user, Auth: auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
}

// Passwords and keyboard-interactive are refused whatever is typed (the
// server offers neither: its only method is publickey), and a key that is
// not one of the owner's logs nobody in.
func TestRescueSSHRefuses(t *testing.T) {
	owner, stranger := rescueKey(t), rescueKey(t)
	r, lb := startRescue(t, owner.PublicKey())
	for name, auth := range map[string]ssh.AuthMethod{
		"password":       ssh.Password("root"),
		"empty password": ssh.Password(""),
		"keyboard-interactive": ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
			return []string{"root"}, nil
		}),
		"unknown key": ssh.PublicKeys(stranger),
	} {
		for _, user := range []string{"root", "admin"} {
			if c, err := rescueDial(r.Addr(), user, auth); err == nil {
				c.Close()
				t.Errorf("%s as %s: logged in", name, user)
			}
		}
	}
	// "none" is refused too (no NoClientAuth)
	if c, err := rescueDial(r.Addr(), "root"); err == nil {
		c.Close()
		t.Error("no authentication: logged in")
	}
	if !strings.Contains(lb.text(), "is not a rescue key") {
		t.Errorf("log has no refused key:\n%s", lb.text())
	}
}

// One of the owner's keys logs in, as any user name, and gets root's
// shell; a key taken out of the set ends its session at once.
func TestRescueSSHKeyLogin(t *testing.T) {
	owner, other := rescueKey(t), rescueKey(t)
	r, lb := startRescue(t, owner.PublicKey(), other.PublicKey())
	// a client that offers a stranger's key first, then the owner's
	c, err := rescueDial(r.Addr(), "ankur", ssh.PublicKeys(rescueKey(t), owner))
	if err != nil {
		t.Fatalf("owner's key refused: %v\n%s", err, lb.text())
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.CombinedOutput("echo rescue-ok $USER")
	if err != nil || strings.TrimSpace(string(out)) != "rescue-ok root" {
		t.Fatalf("command: %q %v", out, err)
	}
	if !strings.Contains(lb.text(), `rescue ssh: login user="ankur" from 127.0.0.1 with key `+ssh.FingerprintSHA256(owner.PublicKey())) {
		t.Errorf("no login line:\n%s", lb.text())
	}
	// the other key stays, the owner's goes: its connection ends
	r.SetKeys([]ssh.PublicKey{other.PublicKey()})
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a removed key's connection stayed open")
	}
	if c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("a removed key still logs in")
	}
	c3, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(other))
	if err != nil {
		t.Fatalf("the remaining key: %v", err)
	}
	c3.Close()
}

// No key: nothing could log in, so there is no listener at all.
func TestRescueSSHNoKeysNoListener(t *testing.T) {
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: func(string, ...any) {}}
	if err := r.Start(); err == nil || r.Addr() != nil {
		r.Close()
		t.Fatalf("started with no keys: %v", err)
	}
	r.SetKeys(nil)
	if err := r.Start(); err == nil || r.Addr() != nil {
		r.Close()
		t.Fatal("started with an empty key set")
	}
}

// Closed (Admit false): a new connection is closed before the handshake;
// a session already open stays.
func TestRescueSSHAdmit(t *testing.T) {
	owner := rescueKey(t)
	var open atomic.Bool
	open.Store(true)
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf, Admit: open.Load,
		Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir()}}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open.Store(false)
	if c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("logged in while closed")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatalf("the open session was cut: %v", err)
	}
	if out, err := s.CombinedOutput("echo still"); err != nil || strings.TrimSpace(string(out)) != "still" {
		t.Errorf("open session: %q %v", out, err)
	}
	if !strings.Contains(lb.text(), "the rescue is closed") {
		t.Errorf("no refusal line:\n%s", lb.text())
	}
}

// Close ends the listener alone: an open session goes on, and Idle is
// closed once it ended (cmd/udeco-ap -rescue-sshd's drain).
func TestRescueSSHIdle(t *testing.T) {
	owner := rescueKey(t)
	r, _ := startRescue(t, owner.PublicKey())
	select {
	case <-r.Idle():
	default:
		t.Fatal("Idle not closed with no connection")
	}
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := r.Addr()
	r.Close()
	if c2, err := rescueDial(addr, "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("a login after Close")
	}
	idle := r.Idle()
	if n := r.Open(); n != 1 {
		t.Errorf("Open %d, want 1", n)
	}
	if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("the open session was cut by Close: %v", err)
	}
	select {
	case <-idle:
		t.Fatal("Idle closed with a session open")
	default:
	}
	c.Close()
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("Idle not closed after the last session ended")
	}
	if n := r.Open(); n != 0 {
		t.Errorf("Open %d, want 0", n)
	}
}

// Connections that never log in cannot fill the server: with every slot
// taken, the oldest one not logged in is closed for the new one, so the
// owner's key still gets in. Logged-in sessions are never closed for a
// new connection: with every slot logged in, a new one is refused.
func TestRescueSSHPreLoginEvicted(t *testing.T) {
	owner := rescueKey(t)
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf,
		Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir(), MaxConns: 2, AuthTimeout: 30 * time.Second}}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// two silent connections (under the per-source cap) take both slots
	var silent []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", r.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.Open() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.Open(); n != 2 {
		t.Fatalf("Open %d, want 2 silent connections", n)
	}
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("the owner was kept out by connections that never logged in: %v\n%s", err, lb.text())
	}
	defer c.Close()
	if !strings.Contains(lb.text(), "every slot taken: a connection from 127.0.0.1 that had not logged in") {
		t.Errorf("no eviction line:\n%s", lb.text())
	}
	// the oldest silent connection was the one closed
	silent[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := silent[0].Read(make([]byte, 512)); err != nil {
		t.Fatalf("the oldest silent connection: %v", err) // the server's version line first
	}
	if _, err := io.ReadAll(silent[0]); err != nil {
		t.Errorf("the oldest silent connection was not closed: %v", err)
	}
	// a second owner session takes the other silent one's slot; then
	// every slot is logged in and a third is refused
	c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("second session: %v", err)
	}
	defer c2.Close()
	if c3, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c3.Close()
		t.Error("a logged-in session was closed for a new connection")
	}
	for _, c := range []*ssh.Client{c, c2} {
		if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			t.Errorf("a logged-in session was cut: %v", err)
		}
	}
	// EndSessions ends them all, the listener stays
	r.EndSessions("test")
	for _, c := range []*ssh.Client{c, c2} {
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a session outlived EndSessions")
		}
	}
	if r.Addr() == nil {
		t.Error("EndSessions closed the listener")
	}
}

// A host key file that cannot be used does not keep the owner out.
func TestRescueSSHBadHostKey(t *testing.T) {
	owner := rescueKey(t)
	dir := t.TempDir()
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(dir, "missing-dir", "k.pem"), Logf: func(string, ...any) {},
		Site: SiteOptions{Shell: "/bin/sh", Home: dir}}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// authorized_keys lines: plain keys only; options, junk and two keys on a
// line are skipped (never obeyed half), comments and blanks ignored, a
// duplicate taken once.
func TestParseRescueKeys(t *testing.T) {
	a, b := rescueKey(t), rescueKey(t)
	la := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a.PublicKey())))
	lb := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(b.PublicKey())))
	text := strings.Join([]string{
		"# the owner",
		"",
		la + " owner@laptop",
		`from="10.0.0.1" ` + lb,
		"not a key",
		la,
		"\t" + lb + "\r",
	}, "\n")
	keys, skipped := ParseRescueKeys([]byte(text))
	if len(keys) != 2 || keyCred(keys[0]) != keyCred(a.PublicKey()) || keyCred(keys[1]) != keyCred(b.PublicKey()) {
		t.Errorf("keys %d", len(keys))
	}
	if len(skipped) != 2 || !strings.HasPrefix(skipped[0], "line 4: has options") || !strings.HasPrefix(skipped[1], "line 5: not a public key") {
		t.Errorf("skipped %q", skipped)
	}
	if k, s := ParseRescueKeys(nil); len(k) != 0 || len(s) != 0 {
		t.Errorf("empty: %v %v", k, s)
	}
}
