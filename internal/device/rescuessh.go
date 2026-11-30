// SPDX-License-Identifier: GPL-2.0-or-later

package device

// The break-glass SSH (cmd/udeco-ap rescue.go): the owner's way into a
// remote unit whose agent, controller or TP-Link boot is stuck. It is the
// site shell of sitessh.go (the same login shell or command on a PTY or
// pipes, session cap, idle timeout, hang-up of the process group) behind
// its own listener and its own login rule:
//
//   - public-key logins only, with one of the owner's keys (SetKeys: the
//     agent reads them from rescue_authorized_keys). There is no password
//     callback and no keyboard-interactive callback, so both methods are
//     always refused (golang.org/x/crypto/ssh answers them with a
//     failure); with no key at all nothing logs in;
//   - any user name: the shell is root's (the agent's own credentials,
//     HOME /root) whatever the client sends, so a name cannot widen or
//     narrow what a key gets;
//   - Admit (the agent's open/closed state) decides each new connection
//     before the handshake; a session already open is never cut by it;
//   - a key taken out of the set ends that key's sessions at once;
//   - Close ends the listener alone: the open sessions go on, and Idle
//     tells when the last one ended (EndSessions ends them);
//   - a source holds at most maxPreAuthPerSource connections that have not
//     logged in, and when every slot (Site.MaxConns) is taken, the oldest
//     connection that has not logged in is closed for the new one (as
//     OpenSSH's MaxStartups does): clients that connect and send nothing
//     cannot keep the owner out, whose key login takes well under a
//     second. A logged-in session is never closed for a new one;
//   - IPv6 link-local sources (fe80::1%br-lan) are served like any other:
//     the owner's way in when br-lan has no IPv4.
//
// Only the user name given, the source, the key's fingerprint and the
// result are logged.

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// rescueUser is who a rescue login runs as.
const rescueUser = "root"

// rescueNoteEvery: a refusal's log line at most this often per source and
// reason.
const rescueNoteEvery = time.Minute

// RescueSSH is the key-only break-glass listener. Zero values in Site take
// sitessh.go's defaults.
type RescueSSH struct {
	Listen  string // e.g. [::]:2022
	HostKey string // the PEM host key (shared with SSHAdopt: one identity per unit)
	Site    SiteOptions
	// Admit, when set, decides each new connection (false: it is closed
	// before the handshake). Called from the accept goroutine.
	Admit func() bool
	// Logf replaces log.Printf.
	Logf func(string, ...any)
	// listen replaces net.Listen, randN math/rand's IntN (tests).
	listen func(network, addr string) (net.Listener, error)
	randN  func(n int) int

	mu      sync.Mutex
	ln      net.Listener
	inner   *SSHAdopt     // the site-shell machinery (sitessh.go)
	open    int           // connections served (admit to serve's end)
	idle    chan struct{} // closed when open drops to 0 (Idle)
	preauth map[string]int
	pending map[net.Conn]pendingConn // not logged in yet
	seq     uint64                   // connections admit took, for pendingConn.seq
	dropped map[net.Conn]bool        // closed by admit for another, its serve not ended yet
	noted   map[string]time.Time
}

// pendingConn is a connection admit took that has not logged in yet.
type pendingConn struct {
	host string
	at   time.Time
	seq  uint64 // admit order
}

func (r *RescueSSH) logf(f string, a ...any) {
	if r.Logf != nil {
		r.Logf(f, a...)
		return
	}
	log.Printf(f, a...)
}

func (r *RescueSSH) init() {
	if r.inner != nil {
		return
	}
	r.inner = &SSHAdopt{Site: &r.Site}
	r.inner.siteInit()
	r.inner.site.cfg = SiteSSH{On: true, Users: []SiteUser{{Name: rescueUser}}, NoPasswords: true}
	r.preauth = map[string]int{}
	r.pending = map[net.Conn]pendingConn{}
	r.dropped = map[net.Conn]bool{}
	r.noted = map[string]time.Time{}
}

// SetKeys replaces the keys that log in; the sessions of a key no longer
// in the set end at once. Safe for concurrent use, also before Start.
func (r *RescueSSH) SetKeys(keys []ssh.PublicKey) {
	r.mu.Lock()
	r.init()
	rt := &r.inner.site
	r.mu.Unlock()
	var ks []ssh.PublicKey
	for _, k := range keys {
		if k != nil && !containsKey(ks, k) {
			ks = append(ks, k)
		}
	}
	rt.mu.Lock()
	rt.cfg.Keys = ks
	var cut []*siteConn
	for sc := range rt.conns {
		if !rt.cfg.credOK(sc.user, sc.hash) {
			cut = append(cut, sc)
		}
	}
	rt.mu.Unlock()
	for _, sc := range cut {
		sc.revoked.Store(true)
		sc.close("its key was taken out of the rescue keys")
	}
}

// EndSessions ends every logged-in session (why is logged); a connection
// not logged in yet ends at its login deadline. The listener is left as
// it is.
func (r *RescueSSH) EndSessions(why string) {
	r.mu.Lock()
	r.init()
	rt := &r.inner.site
	r.mu.Unlock()
	rt.mu.Lock()
	cut := make([]*siteConn, 0, len(rt.conns))
	for sc := range rt.conns {
		cut = append(cut, sc)
	}
	rt.mu.Unlock()
	for _, sc := range cut {
		sc.close(why)
	}
}

// Keys is how many keys log in now.
func (r *RescueSSH) Keys() int {
	r.mu.Lock()
	r.init()
	rt := &r.inner.site
	r.mu.Unlock()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.cfg.Keys)
}

// LoggedIn is how many rescue connections are logged in now (the agent's
// updater waits while any is: cmd/udeco-ap update.go).
func (r *RescueSSH) LoggedIn() int {
	r.mu.Lock()
	r.init()
	rt := &r.inner.site
	r.mu.Unlock()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.conns)
}

// Open is how many connections it serves now, logged in or not (the
// slots admit takes and serve gives back).
func (r *RescueSSH) Open() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.open
}

// Idle is closed once it serves no connection (already closed when it
// serves none): after Close, the open sessions' end (cmd/udeco-ap
// -rescue-sshd waits on it before it exits).
func (r *RescueSSH) Idle() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.open == 0 {
		c := make(chan struct{})
		close(c)
		return c
	}
	if r.idle == nil {
		r.idle = make(chan struct{})
	}
	return r.idle
}

func containsKey(ks []ssh.PublicKey, k ssh.PublicKey) bool {
	for _, x := range ks {
		if keyCred(x) == keyCred(k) {
			return true
		}
	}
	return false
}

// ParseRescueKeys reads an authorized_keys text: one plain public key per
// line ("<type> <base64> [comment]"), blank lines and # comments ignored.
// A line with options (from=, command=, ...) is skipped, not obeyed: the
// rescue server does not implement them, and ignoring one would give the
// key more than its line says. skipped lists each line not taken, by
// number and why.
func ParseRescueKeys(b []byte) (keys []ssh.PublicKey, skipped []string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		switch {
		case err != nil:
			skipped = append(skipped, fmt.Sprintf("line %d: not a public key", n))
		case len(opts) > 0:
			skipped = append(skipped, fmt.Sprintf("line %d: has options (not supported)", n))
		case len(bytes.TrimSpace(rest)) > 0:
			skipped = append(skipped, fmt.Sprintf("line %d: more than one key", n))
		case containsKey(keys, k):
		default:
			keys = append(keys, k)
		}
	}
	if sc.Err() != nil {
		skipped = append(skipped, fmt.Sprintf("line %d: %v", n+1, sc.Err()))
	}
	return keys, skipped
}

// rescueHostKeys are SSHAdopt's host keys (RSA, the console's, and
// ed25519), so the unit shows one identity. A host key file that cannot be
// read or written must not keep the owner out: an ed25519 key for this run
// only is used then (logged).
func (r *RescueSSH) rescueHostKeys() []ssh.Signer {
	var out []ssh.Signer
	if s, err := loadOrCreateHostKey(r.HostKey); err == nil {
		out = append(out, s)
	} else {
		r.logf("rescue ssh: host key %s: %v (a key for this run only)", r.HostKey, err)
		if _, priv, err := ed25519.GenerateKey(rand.Reader); err == nil {
			if s, err := ssh.NewSignerFromKey(priv); err == nil {
				out = append(out, s)
			}
		}
	}
	if s, err := loadOrCreateRSAHostKey(strings.TrimSuffix(r.HostKey, ".pem") + "_rsa.pem"); err == nil {
		out = append(out, s)
	}
	return out
}

// Start listens and serves. It fails when there is no key (nothing could
// log in: no listener at all) or the address cannot be bound.
func (r *RescueSSH) Start() error {
	if r.Keys() == 0 {
		return errors.New("rescue ssh: no keys: not listening")
	}
	signers := r.rescueHostKeys()
	if len(signers) == 0 {
		return errors.New("rescue ssh: no host key")
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: r.publicKey, MaxAuthTries: 6,
		ServerVersion: "SSH-2.0-dropbear_2019.78",
		AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
			// a client offers "none" first; the rest are refusals
			if err != nil && method != "none" && method != "publickey" {
				r.note(hostOf(c.RemoteAddr()), method+" refused (keys only)")
			}
		}}
	for _, s := range signers {
		cfg.AddHostKey(s)
	}
	listen := r.listen
	if listen == nil {
		listen = net.Listen
	}
	ln, err := listen("tcp", r.Listen)
	if h, p, serr := net.SplitHostPort(r.Listen); err != nil && serr == nil && h == "::" {
		// a kernel without IPv6: the IPv4 wildcard alone
		if ln4, err4 := listen("tcp", net.JoinHostPort("0.0.0.0", p)); err4 == nil {
			r.logf("rescue ssh: %s: %v: listening on IPv4 alone", r.Listen, err)
			ln, err = ln4, nil
		}
	}
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.ln = ln
	r.mu.Unlock()
	go r.accept(ln, cfg)
	return nil
}

// Addr is the bound address (nil before Start).
func (r *RescueSSH) Addr() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln == nil {
		return nil
	}
	return r.ln.Addr()
}

// Close stops listening; open sessions go on until they end (Idle).
func (r *RescueSSH) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ln != nil {
		r.ln.Close()
		r.ln = nil
	}
}

func (r *RescueSSH) accept(ln net.Listener, cfg *ssh.ServerConfig) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				r.logf("rescue ssh: accept: %v", err)
			}
			return
		}
		host := hostOf(c.RemoteAddr())
		if r.Admit != nil && !r.Admit() {
			r.note(host, "the rescue is closed")
			c.Close()
			continue
		}
		reason, old, held := r.admit(host, c)
		if old != nil {
			old.Close()
			r.logf("rescue ssh: every slot taken: a connection from %s that had not logged in after %s closed for one from %s",
				hostOf(old.RemoteAddr()), held.Round(time.Millisecond), host)
		}
		if reason != "" {
			r.note(host, reason)
			c.Close()
			continue
		}
		go r.serve(c, cfg, host)
	}
}

// admit takes a connection slot and one of host's pre-login slots for c
// (reason "": taken), released by serve. With every slot taken, a
// connection not logged in yet makes room (evict): it is returned (old,
// with how long it was held) for the caller to close, and its slot counts
// as free from now on (dropped), though its serve gives it back only as it
// ends. None once Close ran: a connection accepted just before it must
// not outlive an Idle that already reported none.
func (r *RescueSSH) admit(host string, c net.Conn) (reason string, old net.Conn, held time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.ln == nil:
		return "not listening any more", nil, 0
	case r.preauth[host] >= maxPreAuthPerSource:
		return "too many connections not logged in", nil, 0
	case r.open-len(r.dropped) >= r.Site.maxConns():
		if len(r.pending) == 0 {
			return "too many connections", nil, 0
		}
		if old, held = r.evict(host); old == nil {
			return "too many connections not logged in", nil, 0
		}
	}
	r.open++
	r.preauth[host]++
	r.seq++
	r.pending[c] = pendingConn{host: host, at: time.Now(), seq: r.seq}
	return "", old, held
}

// evict takes out of pending the connection that a new one from host
// replaces: one of the source holding the most, the new one counted.
// Oldest-first let a host that reconnects each dropped connection at once
// (from its IPv4 and its fe80:: address) reach the owner's handshake
// within a few round trips; this way its connections evict each other,
// and the owner's lone one is at stake only when every source holds one.
// Sources holding as many, and the connection within the source, are
// drawn at random (as OpenSSH's MaxStartups drops), so no one can aim at
// a given handshake. nil: the draw fell on host itself, which holds only
// the new one (refused). r.mu held.
func (r *RescueSSH) evict(host string) (old net.Conn, held time.Duration) {
	n := map[string]int{host: 1}
	for _, p := range r.pending {
		n[p.host]++
	}
	most := 0
	var tied []string
	for h, k := range n {
		switch {
		case k > most:
			most, tied = k, append(tied[:0], h)
		case k == most:
			tied = append(tied, h)
		}
	}
	slices.Sort(tied) // a fixed order for the draw (tests' randN)
	src := tied[r.pick(len(tied))]
	var cs []net.Conn
	for pc, p := range r.pending {
		if p.host == src {
			cs = append(cs, pc)
		}
	}
	if len(cs) == 0 {
		return nil, 0
	}
	slices.SortFunc(cs, func(a, b net.Conn) int { return cmp.Compare(r.pending[a].seq, r.pending[b].seq) })
	old = cs[r.pick(len(cs))]
	held = time.Since(r.pending[old].at)
	delete(r.pending, old)
	r.dropped[old] = true
	return old, held
}

// pick draws one of n.
func (r *RescueSSH) pick(n int) int {
	if n <= 1 {
		return 0
	}
	if r.randN != nil {
		return r.randN(n)
	}
	return mrand.IntN(n)
}

// loggedIn gives host's pre-login slot back once c's handshake ended,
// logged in or not.
func (r *RescueSSH) loggedIn(host string, c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.preauth[host]--; r.preauth[host] <= 0 {
		delete(r.preauth, host)
	}
	delete(r.pending, c)
}

// note logs a refusal for src at most once per rescueNoteEvery and reason.
func (r *RescueSSH) note(src, reason string) {
	k := src + " " + reason
	now := time.Now()
	r.mu.Lock()
	t, seen := r.noted[k]
	say := !seen || now.Sub(t) > rescueNoteEvery
	if say {
		r.noted[k] = now
		if len(r.noted) > maxTrackedSources {
			for k2, t2 := range r.noted {
				if now.Sub(t2) > rescueNoteEvery {
					delete(r.noted, k2)
				}
			}
		}
	}
	r.mu.Unlock()
	if say {
		r.logf("rescue ssh: login from %s refused: %s", src, reason)
	}
}

// publicKey takes one of the owner's keys, for any user name.
func (r *RescueSSH) publicKey(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	cred := keyCred(key)
	rt := &r.inner.site
	rt.mu.Lock()
	ok := rt.cfg.credOK(rescueUser, cred)
	rt.mu.Unlock()
	if !ok {
		r.note(hostOf(c.RemoteAddr()), "key "+ssh.FingerprintSHA256(key)+" is not a rescue key")
		return nil, errSiteDenied
	}
	return &ssh.Permissions{Extensions: map[string]string{permSiteUser: rescueUser, permSiteHash: cred}}, nil
}

func (r *RescueSSH) serve(c net.Conn, cfg *ssh.ServerConfig, host string) {
	defer func() {
		r.mu.Lock()
		delete(r.dropped, c)
		if r.open--; r.open == 0 && r.idle != nil {
			close(r.idle)
			r.idle = nil
		}
		r.mu.Unlock()
	}()
	defer c.Close()
	c.SetDeadline(time.Now().Add(r.Site.authTimeout()))
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	r.loggedIn(host, c)
	if err != nil {
		return // a refused key or method is noted by its callback
	}
	c.SetDeadline(time.Time{})
	cred := sc.Permissions.Extensions[permSiteHash]
	conn := &siteConn{user: rescueUser, hash: cred, src: host, nc: c, procs: map[*siteProc]struct{}{}}
	in := r.inner
	if !in.register(conn) {
		r.logf("rescue ssh: login user=%s from %s refused: the key was taken out meanwhile", logName(sc.User()), host)
		return
	}
	defer in.unregister(conn)
	r.logf("rescue ssh: login user=%s from %s with key %s", logName(sc.User()), host, strings.TrimPrefix(cred, "key:"))
	in.watchIdle(conn)
	go ssh.DiscardRequests(reqs) // no port forwarding
	for nc := range chans {
		conn.touch()
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.Prohibited, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go in.siteSession(conn, ch, creqs)
	}
	conn.closing.Store(true)
}
