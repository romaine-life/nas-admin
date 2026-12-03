package nas

// Runs the Go and the Rust crate (rust/examples/side_by_side.rs) on the same cases and
// compares what each did: SetupMachine against a throwaway SSH server started here,
// Sudo through a stand-in ssh, and DSM's Login, Call and Logout against a stand-in DSM
// that records the requests' bytes. ssh, ssh-keygen and git are this test binary run
// under those names (TestMain), so nothing real is reached: no NAS, no OpenBao (the
// password is a test one, given as baoRead would give it), no ~/.ssh (USERPROFILE is a
// temporary folder) and no git config. It runs only when NAS_ADMIN_SIDE_BY_SIDE names the
// Rust driver:
//
//	cargo build --manifest-path rust/Cargo.toml --example side_by_side
//	NAS_ADMIN_SIDE_BY_SIDE=target/debug/examples/side_by_side.exe go test -run TestSideBySide -v .

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"forgejo.romaine.life/romaine-life/netclient"
	"golang.org/x/crypto/ssh"
)

// standOut is one write a stand-in program makes: to stdout (1) or stderr (2).
type standOut struct {
	Fd   int    `json:"fd"`
	Text string `json:"text"`
}

// standPlan is what a stand-in program does when run under a name: "ssh", "ssh-keygen",
// "git get" (git config --get-all) or "git add".
type standPlan struct {
	Out   []standOut `json:"out,omitempty"`
	Exit  int        `json:"exit,omitempty"`
	Pub   string     `json:"pub,omitempty"`   // ssh-keygen: the .pub file it writes
	NoKey bool       `json:"noKey,omitempty"` // ssh-keygen: writes no files
}

// standRec is what a stand-in program was given.
type standRec struct {
	Prog  string   `json:"prog"`
	Args  []string `json:"args"`
	Stdin string   `json:"stdin"`
}

func TestMain(m *testing.M) {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if os.Getenv("NAS_ADMIN_STANDIN_LOG") != "" && (name == "ssh" || name == "ssh-keygen" || name == "git") {
		os.Exit(standIn(name))
	}
	os.Exit(m.Run())
}

// standIn records how it was run and does what its plan says.
func standIn(name string) int {
	stdin, _ := io.ReadAll(os.Stdin)
	args := os.Args[1:]
	rec, _ := json.Marshal(standRec{Prog: name, Args: args, Stdin: string(stdin)})
	if f, err := os.OpenFile(os.Getenv("NAS_ADMIN_STANDIN_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		f.Write(append(rec, '\n'))
		f.Close()
	}
	var plans map[string]standPlan
	json.Unmarshal([]byte(os.Getenv("NAS_ADMIN_STANDIN_PLAN")), &plans)
	key := name
	if name == "git" {
		key = "git add"
		if strings.Contains(strings.Join(args, " "), "--get-all") {
			key = "git get"
		}
	}
	p := plans[key]
	if name == "ssh-keygen" && !p.NoKey {
		path := ""
		for i, a := range args {
			if a == "-f" && i+1 < len(args) {
				path = args[i+1]
			}
		}
		if err := os.WriteFile(path, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nstand-in\n"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "Saving key %q failed: %v\n", path, err)
			return 1
		}
		os.WriteFile(path+".pub", []byte(p.Pub), 0o644)
	}
	for _, o := range p.Out {
		if o.Fd == 2 {
			os.Stderr.WriteString(o.Text)
		} else {
			os.Stdout.WriteString(o.Text)
		}
	}
	return p.Exit
}

// sshCase is how the throwaway SSH server behaves.
type sshCase struct {
	keys        []ssh.Signer
	password    string // the one it takes
	noPassword  bool   // it offers only publickey
	closeAtOnce bool
	rejectExec  bool
	out         []standOut
	exit        int // -1: no exit-status
	signal      string
	signalMsg   string
}

// sshSeen is what the server saw.
type sshSeen struct {
	Methods  []string `json:"methods"`
	Password []string `json:"password"` // "right" or "wrong" for each try
	Exec     []string `json:"exec"`
	Stdin    []string `json:"stdin"`
}

type sshServer struct {
	addr string
	mu   sync.Mutex
	c    sshCase
	seen sshSeen
}

func startSSH(t *testing.T) *sshServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &sshServer{addr: ln.Addr().String()}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *sshServer) set(c sshCase) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.c, s.seen = c, sshSeen{}
}

func (s *sshServer) take() sshSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := s.seen
	s.seen = sshSeen{}
	return seen
}

func (s *sshServer) serve(conn net.Conn) {
	defer conn.Close()
	s.mu.Lock()
	c := s.c
	s.mu.Unlock()
	if c.closeAtOnce {
		// Half closed, so the client reads the connection's end (EOF), and nothing it
		// sent is left unread to turn the close into a reset.
		conn.(*net.TCPConn).CloseWrite()
		io.Copy(io.Discard, conn)
		return
	}
	cfg := &ssh.ServerConfig{
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			s.mu.Lock()
			s.seen.Methods = append(s.seen.Methods, method)
			s.mu.Unlock()
		},
	}
	if c.noPassword {
		cfg.PublicKeyCallback = func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, errors.New("no")
		}
	} else {
		cfg.PasswordCallback = func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			right := m.User() == "automation" && string(pw) == c.password
			s.mu.Lock()
			s.seen.Password = append(s.seen.Password, map[bool]string{true: "right", false: "wrong"}[right])
			s.mu.Unlock()
			if right {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
	for _, k := range c.keys {
		cfg.AddHostKey(k)
	}
	_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs, c)
	}
}

func (s *sshServer) session(ch ssh.Channel, reqs <-chan *ssh.Request, c sshCase) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		cmd := ""
		if len(req.Payload) >= 4 {
			cmd = string(req.Payload[4:])
		}
		s.mu.Lock()
		s.seen.Exec = append(s.seen.Exec, cmd)
		s.mu.Unlock()
		if c.rejectExec {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		in, _ := io.ReadAll(ch)
		s.mu.Lock()
		s.seen.Stdin = append(s.seen.Stdin, string(in))
		s.mu.Unlock()
		for _, o := range c.out {
			if o.Fd == 2 {
				ch.Stderr().Write([]byte(o.Text))
			} else {
				ch.Write([]byte(o.Text))
			}
		}
		if c.signal != "" {
			msg := ssh.Marshal(struct {
				Signal     string
				CoreDumped bool
				Error      string
				Lang       string
			}{c.signal, false, c.signalMsg, ""})
			ch.SendRequest("exit-signal", false, msg)
		}
		if c.exit >= 0 {
			ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(c.exit)))
		}
		return
	}
}

// dsmServer is a stand-in DSM: it records each request's bytes and answers in turn
// from its list.
type dsmServer struct {
	mu      sync.Mutex
	answers []dsmAnswer
	seen    []string
}

type dsmAnswer struct {
	status int
	body   string
}

func (d *dsmServer) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			br := bufio.NewReader(conn)
			for {
				var raw bytes.Buffer
				length := 0
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					raw.WriteString(line)
					name, value, _ := strings.Cut(strings.TrimRight(line, "\r\n"), ":")
					if strings.EqualFold(name, "content-length") {
						length, _ = strconv.Atoi(strings.TrimSpace(value))
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				body := make([]byte, length)
				if _, err := io.ReadFull(br, body); err != nil {
					return
				}
				raw.Write(body)
				d.mu.Lock()
				d.seen = append(d.seen, raw.String())
				a := dsmAnswer{500, ""}
				if len(d.answers) > 0 {
					a, d.answers = d.answers[0], d.answers[1:]
				}
				d.mu.Unlock()
				fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
					a.status, http.StatusText(a.status), len(a.body), a.body)
			}
		}()
	}
}

// testCert is a certificate for DSM's name, for the Go client to trust the stand-in.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "nas.home.romaine.life"},
		DNSNames: []string{"nas.home.romaine.life"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// sideRun is what one side did in a case.
type sideRun struct {
	Err     string            `json:"err"`
	CallErr string            `json:"callErr"`
	Out     string            `json:"out"`
	Files   map[string]string `json:"files"`
	Ran     []standRec        `json:"ran"`
	SSH     sshSeen           `json:"ssh"`
	DSM     []string          `json:"dsm"`
}

const testPassword = "stand-in password, not a real one"

var baoAnswer = `{"data":{"data":{"password":"` + testPassword + `"}}}`

type sbsCase struct {
	name       string
	op         string // setup, sudo, dsm
	prepare    func(home string)
	plans      map[string]standPlan
	ssh        sshCase
	bao        string // OpenBao's answer; empty for baoAnswer
	baoErr     string
	command    string // sudo
	call       [3]string
	params     map[string]string
	answers    []dsmAnswer
	noServer   bool // setup: nothing listens at the address
	noStandIns bool
}

func TestSideBySide(t *testing.T) {
	driver := os.Getenv("NAS_ADMIN_SIDE_BY_SIDE")
	if driver == "" {
		t.Skip("NAS_ADMIN_SIDE_BY_SIDE does not name the Rust driver")
	}
	driver, _ = filepath.Abs(driver)
	work := t.TempDir()

	// The stand-in programs: this test binary under their names.
	bin := filepath.Join(work, "bin")
	os.MkdirAll(bin, 0o700)
	self, _ := os.ReadFile(os.Args[0])
	for _, n := range []string{"ssh", "ssh-keygen", "git"} {
		if err := os.WriteFile(filepath.Join(bin, n+".exe"), self, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	origPath := os.Getenv("PATH")
	empty := filepath.Join(work, "empty")
	os.MkdirAll(empty, 0o700)

	// Host keys.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := ssh.NewSignerFromKey(edPriv)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := ssh.NewSignerFromKey(ecPriv)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, _ := ssh.NewSignerFromKey(rsaPriv)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherPriv)
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	certified := func(principals []string) ssh.Signer {
		c := &ssh.Certificate{Key: ed.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: principals,
			ValidBefore: ssh.CertTimeInfinity, KeyId: "nas"}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewCertSigner(c, ed)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	all := []ssh.Signer{ed, ec, rs}

	server := startSSH(t)
	host := "[127.0.0.1]:" + server.addr[strings.LastIndex(server.addr, ":")+1:]
	knownLine := func(k ssh.PublicKey) string {
		return host + " " + k.Type() + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))[len(k.Type())+1:])
	}
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()

	dsm := &dsmServer{}
	tlsCert, pool := testCert(t)
	tlsLn, _ := net.Listen("tcp", "127.0.0.1:0")
	plainLn, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { tlsLn.Close(); plainLn.Close() })
	go dsm.serve(tls.NewListener(tlsLn, &tls.Config{Certificates: []tls.Certificate{tlsCert}, NextProtos: []string{"http/1.1"}}))
	go dsm.serve(plainLn)
	// The Go's DSM client is netclient's shared one: pointed at the stand-in for this test.
	shared := netclient.Client()
	oldTransport := shared.Transport
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", tlsLn.Addr().String())
	}
	base.TLSClientConfig = &tls.Config{RootCAs: pool}
	shared.Transport = netclient.NewTransport(netclient.Options{Base: base})
	t.Cleanup(func() { shared.Transport = oldTransport })
	rustURL := "http://" + plainLn.Addr().String() + "/webapi/entry.cgi"

	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl automation@NelsonNAS (pc)"
	keyAndPub := func(home string) {
		os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
		os.WriteFile(filepath.Join(home, ".ssh", "nas_automation"), []byte("key"), 0o600)
		os.WriteFile(filepath.Join(home, ".ssh", "nas_automation.pub"), []byte(pub+"\n"), 0o644)
	}
	sshDir := func(home string) { os.MkdirAll(filepath.Join(home, ".ssh"), 0o700) }
	noise := []standOut{
		{2, "** WARNING: connection is not using a post-quantum key exchange algorithm.\n"},
		{1, "nas-admin ok: "},
		{2, "** This session may be vulnerable to \"store now, decrypt later\" attacks.\r\n"},
		{1, "automation\n"},
		{2, "partial "},
		{1, "mixed\n"},
		{2, "last without newline"},
	}
	okPlans := map[string]standPlan{
		"ssh-keygen": {Pub: pub + "\r\n", Out: []standOut{{1, "Generating public/private ed25519 key pair.\n"}, {2, "keygen note\n"}}},
		"git get":    {Out: []standOut{{1, "C:/other\n"}}},
		"git add":    {},
		"ssh":        {Out: noise},
	}
	with := func(changes map[string]standPlan) map[string]standPlan {
		m := map[string]standPlan{}
		for k, v := range okPlans {
			m[k] = v
		}
		for k, v := range changes {
			m[k] = v
		}
		return m
	}
	good := sshCase{keys: all, password: testPassword, exit: 0}
	sshWith := func(f func(*sshCase)) sshCase {
		c := good
		f(&c)
		return c
	}

	cases := []sbsCase{
		{name: "a fresh machine", op: "setup", prepare: sshDir, plans: okPlans, ssh: good},
		{name: "no .ssh folder", op: "setup", plans: okPlans, ssh: good},
		{name: "all done already", op: "setup", plans: with(map[string]standPlan{"git get": {Out: []standOut{{1, "%(prefix)///NelsonNAS/files/*\n"}}}}), ssh: good,
			prepare: func(home string) {
				keyAndPub(home)
				os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(knownLine(ec.PublicKey())+"\n"), 0o600)
				os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("Host nas-admin\n  HostName nas\n"), 0o600)
			}},
		{name: "the host's key changed", op: "setup", plans: okPlans, ssh: good, prepare: func(home string) {
			keyAndPub(home)
			os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(knownLine(other.PublicKey())+"\n"), 0o600)
		}},
		{name: "the host's other key is known", op: "setup", plans: okPlans, ssh: good, prepare: func(home string) {
			keyAndPub(home)
			os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte(knownLine(ed.PublicKey())+"\n"), 0o600)
		}},
		{name: "the host's key is revoked", op: "setup", plans: okPlans, ssh: good, prepare: func(home string) {
			keyAndPub(home)
			os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("@revoked * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ec.PublicKey())))+"\n"), 0o600)
		}},
		{name: "known_hosts unreadable", op: "setup", plans: okPlans, ssh: good, prepare: func(home string) {
			keyAndPub(home)
			os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("nas ssh-ed25519 !!!\n"), 0o600)
		}},
		{name: "only an ed25519 host key", op: "setup", prepare: sshDir, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.keys = []ssh.Signer{ed} })},
		{name: "only an RSA host key", op: "setup", prepare: sshDir, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.keys = []ssh.Signer{rs} })},
		{name: "a host certificate, its authority unknown", op: "setup", prepare: sshDir, plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.keys = []ssh.Signer{certified([]string{"127.0.0.1"}), ec} })},
		{name: "a host certificate, its authority known", op: "setup", plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.keys = []ssh.Signer{certified([]string{"127.0.0.1"}), ec} }),
			prepare: func(home string) {
				keyAndPub(home)
				os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("@cert-authority "+knownLine(ca.PublicKey())+"\n"), 0o600)
			}},
		{name: "a host certificate for another name", op: "setup", plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.keys = []ssh.Signer{certified([]string{"nas"}), ec} }),
			prepare: func(home string) {
				keyAndPub(home)
				os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), []byte("@cert-authority "+knownLine(ca.PublicKey())+"\n"), 0o600)
			}},
		{name: "the wrong password", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.password = "another" })},
		{name: "no password sign-in offered", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.noPassword = true })},
		{name: "the server ends the connection at once", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.closeAtOnce = true })},
		{name: "nothing listening", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: good, noServer: true},
		{name: "the command refused", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.rejectExec = true })},
		// One stream a case: Go's CombinedOutput copies stdout and stderr in two
		// goroutines, so Go's own order between them is the scheduler's.
		{name: "the script fails", op: "setup", prepare: keyAndPub, plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.exit = 1; c.out = []standOut{{2, "chmod: denied\n"}, {2, "again\n"}} })},
		{name: "the script fails, saying so on stdout", op: "setup", prepare: keyAndPub, plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.exit = 2; c.out = []standOut{{1, "out\n"}, {1, "more"}} })},
		{name: "the script killed", op: "setup", prepare: keyAndPub, plans: okPlans,
			ssh: sshWith(func(c *sshCase) { c.exit = -1; c.signal = "TERM"; c.signalMsg = "stopped" })},
		{name: "the script ends with no status", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: sshWith(func(c *sshCase) { c.exit = -1 })},
		{name: "ssh-keygen fails", op: "setup", prepare: sshDir, ssh: good,
			plans: with(map[string]standPlan{"ssh-keygen": {NoKey: true, Exit: 1, Out: []standOut{{2, "no entropy\n"}}}})},
		{name: "ssh-keygen writes no key", op: "setup", prepare: sshDir, ssh: good,
			plans: with(map[string]standPlan{"ssh-keygen": {NoKey: true}})},
		{name: "git refuses the trust", op: "setup", prepare: keyAndPub, ssh: good,
			plans: with(map[string]standPlan{"git add": {Exit: 128}, "git get": {Exit: 1}})},
		{name: "the check fails", op: "setup", prepare: keyAndPub, ssh: good,
			plans: with(map[string]standPlan{"ssh": {Exit: 255, Out: noise}})},
		{name: "OpenBao fails", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: good, baoErr: "device_not_registered"},
		{name: "OpenBao has no password", op: "setup", prepare: keyAndPub, plans: okPlans, ssh: good, bao: `{"data":{"data":{}}}`},
		{name: "no ssh, ssh-keygen or git", op: "setup", prepare: sshDir, ssh: good, noStandIns: true},
		{name: "a config naming other hosts", op: "setup", plans: okPlans, ssh: good, prepare: func(home string) {
			keyAndPub(home)
			os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("host NAS-ADMIN\n\tHostName x\nHost a nas-admin-2\n"), 0o600)
		}},

		{name: "sudo", op: "sudo", command: "synopkg list", plans: okPlans},
		{name: "sudo failing", op: "sudo", command: "ls /root", plans: with(map[string]standPlan{"ssh": {Exit: 1, Out: noise}})},
		{name: "sudo, a crash's exit code", op: "sudo", command: "x", plans: with(map[string]standPlan{"ssh": {Exit: -1073741819}})},
		{name: "sudo, quotes and spaces", op: "sudo", command: `sh -c 'echo "a b" > /tmp/x'`, plans: okPlans},
		{name: "sudo with no ssh", op: "sudo", command: "true", noStandIns: true},
		{name: "sudo, OpenBao fails", op: "sudo", command: "true", plans: okPlans, baoErr: "denied"},

		{name: "DSM call", op: "dsm", call: [3]string{"SYNO.Core.Share", "1", "list"},
			params:  map[string]string{"additional": `["real_path"]`, "name": `"tools"`, "odd": "a b&c=d/é"},
			answers: []dsmAnswer{{200, `{"success":true,"data":{"sid":"S1","synotoken":"T1"}}`}, {200, " {\"data\":{\"shares\":[]},\"success\":true}\n"}, {200, `{"success":true}`}}},
		{name: "DSM call overriding _sid", op: "dsm", call: [3]string{"SYNO.X", "2", "get"}, params: map[string]string{"_sid": "mine", "api": "other"},
			answers: []dsmAnswer{{200, `{"success":true,"data":{"sid":"S2","synotoken":""}}`}, {200, `[1,2]`}, {200, `{}`}}},
		{name: "DSM login refused", op: "dsm", call: [3]string{"SYNO.X", "1", "get"},
			answers: []dsmAnswer{{200, `{"success":false,"error":{"code":400}}`}}},
		{name: "DSM failing", op: "dsm", call: [3]string{"SYNO.X", "1", "get"}, answers: []dsmAnswer{{500, `oops`}}},
		{name: "DSM answering nonsense", op: "dsm", call: [3]string{"SYNO.X", "1", "get"},
			answers: []dsmAnswer{{200, `{"success":true,"data":{"sid":"S","synotoken":"T"}}`}, {200, `{"a":`}, {403, ``}}},
	}

	differ := 0
	for _, c := range cases {
		runs := [2]sideRun{}
		for side := range 2 {
			home := filepath.Join(work, fmt.Sprintf("home-%s-%d", strings.ReplaceAll(c.name, " ", "-"), side))
			os.MkdirAll(home, 0o700)
			if c.prepare != nil {
				c.prepare(home)
			}
			logFile := home + ".ran.jsonl"
			plans, _ := json.Marshal(c.plans)
			path := bin + string(os.PathListSeparator) + origPath
			if c.noStandIns {
				path = empty
			}
			addr := server.addr
			if c.noServer {
				addr = closedAddr
			}
			server.set(c.ssh)
			dsm.mu.Lock()
			dsm.answers, dsm.seen = append([]dsmAnswer{}, c.answers...), nil
			dsm.mu.Unlock()
			answer := baoAnswer
			if c.bao != "" {
				answer = c.bao
			}
			env := map[string]string{
				"USERPROFILE": home, "PATH": path, "NAS_ADMIN_STANDIN_LOG": logFile,
				"NAS_ADMIN_STANDIN_PLAN": string(plans),
			}
			var r sideRun
			if side == 0 {
				r = runGo(c, env, addr, answer)
			} else {
				r = runRust(t, driver, c, env, addr, answer, rustURL)
			}
			r.Files = snapshot(home)
			r.SSH = server.take()
			dsm.mu.Lock()
			r.DSM = dsm.seen
			dsm.mu.Unlock()
			if b, err := os.ReadFile(logFile); err == nil {
				for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
					var rec standRec
					json.Unmarshal([]byte(l), &rec)
					r.Ran = append(r.Ran, rec)
				}
			}
			runs[side] = scrub(r, home, c.name)
		}
		g, rs := runs[0], runs[1]
		wireNote := ""
		if c.op == "dsm" {
			wireNote = compareWire(g.DSM, rs.DSM)
			g.DSM, rs.DSM = nil, nil
		}
		gj, _ := json.MarshalIndent(g, "", "  ")
		rj, _ := json.MarshalIndent(rs, "", "  ")
		if !bytes.Equal(gj, rj) || strings.HasPrefix(wireNote, "DIFFER") {
			differ++
			t.Errorf("%s: differ%s\nGo:   %s\nRust: %s", c.name, "\n"+wireNote, gj, rj)
		} else {
			t.Logf("%s: same (Go's error: %q)%s", c.name, g.Err+g.CallErr, wireNote)
		}
	}
	t.Logf("%d cases, %d differ", len(cases), differ)
}

func runGo(c sbsCase, env map[string]string, addr, answer string) sideRun {
	saved := map[string]string{}
	for k, v := range env {
		saved[k] = os.Getenv(k)
		os.Setenv(k, v)
	}
	defer func() {
		for k, v := range saved {
			os.Setenv(k, v)
		}
	}()
	oldRead, oldAddr := baoRead, sshAddr
	defer func() { baoRead, sshAddr = oldRead, oldAddr }()
	baoRead = func(_ context.Context, path string, out *bytes.Buffer) error {
		if path != "secret/data/nas/automation" {
			return fmt.Errorf("asked for %s", path)
		}
		out.WriteString(answer)
		if c.baoErr != "" {
			return errors.New(c.baoErr)
		}
		return nil
	}
	sshAddr = addr
	var r sideRun
	var out bytes.Buffer
	switch c.op {
	case "setup":
		r.Err = errText(SetupMachine(&out))
	case "sudo":
		r.Err = errText(Sudo(c.command, &out))
	case "dsm":
		s, err := Login()
		if err != nil {
			r.Err = errText(err)
			break
		}
		raw, err := s.Call(c.call[0], c.call[1], c.call[2], c.params)
		if err != nil {
			r.CallErr = errText(err)
		} else {
			out.Write(raw)
		}
		s.Logout()
	}
	r.Out = hex.EncodeToString(out.Bytes())
	return r
}

func runRust(t *testing.T, driver string, c sbsCase, env map[string]string, addr, answer, url string) sideRun {
	cmd := exec.Command(driver)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	call, _ := json.Marshal([]any{c.call[0], c.call[1], c.call[2], c.params})
	if c.params == nil {
		call, _ = json.Marshal([]any{c.call[0], c.call[1], c.call[2], map[string]string{}})
	}
	cmd.Env = append(cmd.Env, "NAS_ADMIN_SBS_OP="+c.op, "NAS_ADMIN_SBS_BAO="+answer, "NAS_ADMIN_SBS_BAO_ERROR="+c.baoErr,
		"NAS_ADMIN_SBS_ADDR="+addr, "NAS_ADMIN_SBS_COMMAND="+c.command, "NAS_ADMIN_SBS_URL="+url, "NAS_ADMIN_SBS_CALL="+string(call))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: the Rust driver: %v\n%s", c.name, err, stderr.String())
	}
	var got struct{ Err, CallErr, Out string }
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s: the Rust driver's answer %q: %v", c.name, b, err)
	}
	r := sideRun{Out: got.Out}
	if got.Err != "" {
		r.Err = "error: " + got.Err
	}
	if got.CallErr != "" {
		r.CallErr = "error: " + got.CallErr
	}
	return r
}

// snapshot is every file under home, by its path from home.
func snapshot(home string) map[string]string {
	files := map[string]string{}
	filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(home, p)
		b, _ := os.ReadFile(p)
		files[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	return files
}

// scrub replaces what differs by side alone (the home folder) with a name.
func scrub(r sideRun, home, name string) sideRun {
	escaped := strings.ReplaceAll(home, `\`, `\\`) // as %q writes it
	rep := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, home, "<home>"), escaped, "<home>")
	}
	r.Err, r.CallErr = rep(r.Err), rep(r.CallErr)
	if b, err := hex.DecodeString(r.Out); err == nil {
		r.Out = rep(string(b))
	}
	for i := range r.Ran {
		for j := range r.Ran[i].Args {
			r.Ran[i].Args[j] = rep(r.Ran[i].Args[j])
		}
	}
	return r
}

// compareWire says how the requests each side sent DSM compare: byte for byte, with the
// Host header (the Go's is DSM's name, the Rust's the stand-in's address) set aside; or
// else what differs, and whether it is only header names' case and order.
func compareWire(goReqs, rustReqs []string) string {
	if len(goReqs) != len(rustReqs) {
		return fmt.Sprintf("DIFFER: Go sent %d requests, Rust %d\nGo:   %q\nRust: %q", len(goReqs), len(rustReqs), goReqs, rustReqs)
	}
	var notes []string
	same := true
	for i := range goReqs {
		g, r := dropHost(goReqs[i]), dropHost(rustReqs[i])
		if g == r {
			continue
		}
		same = false
		gl, gh, gb := splitReq(g)
		rl, rh, rb := splitReq(r)
		if gl != rl || gb != rb || strings.Join(gh, "\n") != strings.Join(rh, "\n") {
			return fmt.Sprintf("DIFFER: request %d\nGo:   %q\nRust: %q", i, goReqs[i], rustReqs[i])
		}
		notes = append(notes, fmt.Sprintf("request %d: same line, headers and body; the header names' case or order differ: Go %q, Rust %q", i, g, r))
	}
	if same {
		return fmt.Sprintf("\n  wire: %d requests byte for byte the same (Host aside)", len(goReqs))
	}
	return "\n  wire: " + strings.Join(notes, "\n  wire: ")
}

func dropHost(raw string) string {
	var keep []string
	for _, l := range strings.SplitAfter(raw, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "host:") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "")
}

// splitReq is a request's line, its headers lower-cased and sorted, and its body.
func splitReq(raw string) (string, []string, string) {
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	var hs []string
	for _, h := range lines[1:] {
		name, value, _ := strings.Cut(h, ":")
		hs = append(hs, strings.ToLower(name)+":"+strings.TrimSpace(value))
	}
	sort.Strings(hs)
	return lines[0], hs, body
}
