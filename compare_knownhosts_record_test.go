package nas

// Records how Go's knownhosts (golang.org/x/crypto/ssh/knownhosts, which SetupMachine
// uses) reads generated known_hosts files and checks host keys against them, into
// compare/knownhosts.jsonl, for the Rust crate's port (rust/src/knownhosts.rs) to check
// on every cargo test: knownhosts.New's callback over plain keys and host certificates,
// Normalize, Line, and the base64 the files hold. It runs only when NAS_ADMIN_RECORD is
// set:
//
//	NAS_ADMIN_RECORD=1 go test -run TestRecordKnownHostsForRust .

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// sshString is an SSH wire string.
func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

// sshMpint is an SSH wire mpint of a positive number.
func sshMpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

// recKeys are fixed keys of each kind Go reads: ed25519 from seeds, ECDSA from fixed
// scalars, RSA from fixed moduli, and host certificates signed by a fixed authority.
type recKeys struct {
	plain []ssh.PublicKey // ed25519 a, ed25519 b, ecdsa p256, ecdsa p384, rsa 2048, rsa 1024
	ca    ssh.PublicKey   // the authority the certificates name
	other ssh.PublicKey   // an authority no file names
	certs []ssh.PublicKey
}

func makeRecKeys(t *testing.T) recKeys {
	var k recKeys
	seed := func(b byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)) }
	for _, b := range []byte{1, 2} {
		pub, err := ssh.NewPublicKey(seed(b).Public())
		if err != nil {
			t.Fatal(err)
		}
		k.plain = append(k.plain, pub)
	}
	for _, c := range []struct {
		curve ecdh.Curve
		name  string
		size  int
	}{{ecdh.P256(), "nistp256", 32}, {ecdh.P384(), "nistp384", 48}} {
		d := bytes.Repeat([]byte{7}, c.size)
		priv, err := c.curve.NewPrivateKey(d)
		if err != nil {
			t.Fatal(err)
		}
		blob := append(sshString([]byte("ecdsa-sha2-"+c.name)), sshString([]byte(c.name))...)
		blob = append(blob, sshString(priv.PublicKey().Bytes())...)
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		k.plain = append(k.plain, pub)
	}
	for _, bits := range []int{2048, 1024} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		n.Add(n, big.NewInt(0x1234567))
		n.SetBit(n, 0, 1)
		blob := append(sshString([]byte("ssh-rsa")), sshMpint(big.NewInt(65537))...)
		blob = append(blob, sshMpint(n)...)
		pub, err := ssh.ParsePublicKey(blob)
		if err != nil {
			t.Fatalf("rsa %d: %v", bits, err)
		}
		k.plain = append(k.plain, pub)
	}
	caKey, otherKey := seed(9), seed(10)
	ca, _ := ssh.NewSignerFromKey(caKey)
	other, _ := ssh.NewSignerFromKey(otherKey)
	k.ca, k.other = ca.PublicKey(), other.PublicKey()
	certify := func(by ssh.Signer, typ uint32, principals []string, after, before uint64, opts map[string]string) ssh.PublicKey {
		c := &ssh.Certificate{
			Key: k.plain[1], Serial: 77, CertType: typ, KeyId: "nas", ValidPrincipals: principals,
			ValidAfter: after, ValidBefore: before, Permissions: ssh.Permissions{CriticalOptions: opts},
		}
		if err := c.SignCert(bytes.NewReader(make([]byte, 64)), by); err != nil {
			t.Fatal(err)
		}
		return c
	}
	forever := uint64(ssh.CertTimeInfinity)
	k.certs = []ssh.PublicKey{
		certify(ca, ssh.HostCert, []string{"nas"}, 0, forever, nil),
		certify(ca, ssh.HostCert, nil, 0, forever, nil),
		certify(ca, ssh.HostCert, []string{"other", "x"}, 0, forever, nil),
		certify(ca, ssh.HostCert, []string{"nas"}, 0, 1000, nil),
		certify(ca, ssh.HostCert, []string{"nas"}, 1<<62, forever, nil),
		certify(other, ssh.HostCert, []string{"nas"}, 0, forever, nil),
		certify(ca, ssh.UserCert, []string{"nas"}, 0, forever, nil),
		certify(ca, ssh.HostCert, []string{"nas"}, 0, forever, map[string]string{"force-command": "x"}),
	}
	return k
}

func recSerialize(k ssh.PublicKey) string {
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal())
}

func recHashed(host string, salt byte) string {
	s := bytes.Repeat([]byte{salt}, 20)
	mac := hmac.New(sha1.New, s)
	mac.Write([]byte(host))
	return "|1|" + base64.StdEncoding.EncodeToString(s) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

var recPatterns = []string{
	"nas", "NAS", "nas,other", "other", "*", "n?s", "*.home", "!nas,*", "nas,!nas", "!other,nas",
	"[nas]:22", "[nas]:2222", "[127.0.0.1]:2222", "127.0.0.1", "192.168.50.44", "::1",
	"[::1]:22", "nas:22", ",nas,", "x.home",
}

// recBadPatterns are patterns Go refuses or reads oddly.
var recBadPatterns = []string{
	"[nas", "nas]", "!", "|2|abc|def", "|1|x", "|1|!!|AAAA", "@nas", "[nas]:x:1", "[::1]",
}

var recAddresses = []string{
	"nas:22", "NAS:22", "nas:2222", "127.0.0.1:2222", "[::1]:22", "x.home:22", "nas", "", "[nas]:22",
	"a:b:c", "[::1]", "other:22",
}

func TestRecordKnownHostsForRust(t *testing.T) {
	if os.Getenv("NAS_ADMIN_RECORD") == "" {
		t.Skip("NAS_ADMIN_RECORD is not set")
	}
	rng := rand.New(rand.NewPCG(86, 22))
	keys := makeRecKeys(t)
	pool := append(append([]ssh.PublicKey{}, keys.plain...), keys.ca, keys.other)
	remotes := append(append([]ssh.PublicKey{}, keys.plain...), keys.certs...)
	patterns := append([]string{}, recPatterns...)
	for i, h := range []string{"nas", "[127.0.0.1]:2222", "NAS", "x.home"} {
		patterns = append(patterns, recHashed(h, byte(i+1)))
	}

	// Half the files hold only well-formed lines, so checks reach the keys.
	wellFormed := false
	keyText := func() string {
		k := pool[rng.IntN(len(pool))]
		if rng.IntN(5) < 3 {
			k = []ssh.PublicKey{keys.plain[0], keys.plain[2], keys.ca}[rng.IntN(3)]
		}
		s := recSerialize(k)
		typ, blob, _ := strings.Cut(s, " ")
		if wellFormed {
			return s
		}
		switch rng.IntN(40) {
		case 0:
			return "ssh-ed25519 " + blob // perhaps the wrong type
		case 1:
			return typ + " " + blob[:len(blob)-rng.IntN(6)-1]
		case 2:
			return typ + " " + blob[:3] + "*" + blob[4:]
		case 3:
			return typ + " " + strings.TrimRight(blob, "=")
		case 4:
			return typ + " " + blob + "=" // more padding than Go takes
		case 5:
			return typ
		case 6:
			return typ + "\t" + blob + "\tcomment here"
		case 7:
			// A blob holding a key with junk after it.
			raw := append(k.Marshal(), 0)
			return typ + " " + base64.StdEncoding.EncodeToString(raw)
		case 8:
			return "rsa-sha2-256 " + base64.StdEncoding.EncodeToString(append(sshString([]byte("rsa-sha2-256")), 0, 0, 0, 1, 3))
		case 9:
			return "x-unknown " + base64.StdEncoding.EncodeToString(sshString([]byte("x-unknown")))
		default:
			return s
		}
	}
	line := func() string {
		switch rng.IntN(12) {
		case 0:
			return ""
		case 1:
			return "# a comment"
		case 2:
			return "   \t "
		}
		var b strings.Builder
		switch rng.IntN(10) {
		case 0:
			b.WriteString("@cert-authority ")
		case 1:
			b.WriteString("@revoked ")
		case 2:
			b.WriteString(" \t")
		}
		if !wellFormed && rng.IntN(10) == 0 {
			b.WriteString(recBadPatterns[rng.IntN(len(recBadPatterns))])
		} else {
			b.WriteString(patterns[rng.IntN(len(patterns))])
		}
		if wellFormed || rng.IntN(30) > 0 {
			b.WriteString([]string{" ", "\t", "  "}[rng.IntN(3)])
			b.WriteString(keyText())
		}
		return b.String()
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "known_hosts")
	type khCase struct {
		Op   string   `json:"op"`
		In   []string `json:"in"`
		Out  string   `json:"out"`
		Keys []string `json:"keys,omitempty"`
	}
	var cases []khCase
	// The keys by number, so each case names its remote key by index.
	var keyHex []string
	for _, k := range remotes {
		keyHex = append(keyHex, hx(string(k.Marshal())))
	}
	cases = append(cases, khCase{Op: "keys", Keys: keyHex})
	for range 3000 {
		wellFormed = rng.IntN(2) == 0
		var content strings.Builder
		for range rng.IntN(7) {
			content.WriteString(line())
			content.WriteString([]string{"\n", "\r\n", "\n"}[rng.IntN(3)])
		}
		if rng.IntN(4) == 0 {
			content.WriteString(line()) // the last line unended
		}
		if err := os.WriteFile(file, []byte(content.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		check, err := knownhosts.New(file)
		for range 4 {
			address := recAddresses[rng.IntN(len(recAddresses))]
			if wellFormed && rng.IntN(2) == 0 {
				address = "nas:22"
			}
			ki := rng.IntN(len(remotes))
			if rng.IntN(2) == 0 {
				ki = []int{0, 2, len(keys.plain), len(keys.plain) + 1}[rng.IntN(4)]
			}
			out := ""
			if err != nil {
				out = errText(err)
			} else if cerr := check(address, &net.TCPAddr{IP: net.IPv4(192, 168, 50, 44), Port: 22}, remotes[ki]); cerr != nil {
				out = errText(cerr)
			} else {
				out = "ok"
			}
			cases = append(cases, khCase{Op: "check", In: []string{hx(content.String()), address, strconv.Itoa(ki)}, Out: out})
		}
	}
	// A line as long as bufio.Scanner allows, and one byte longer, ended and not.
	for _, n := range []int{65534, 65535, 65536, 65537} {
		for _, end := range []string{"\n", ""} {
			content := "# " + strings.Repeat("x", n-2) + end + "nas " + recSerialize(keys.plain[0]) + "\n"
			if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			out := "ok"
			if check, err := knownhosts.New(file); err != nil {
				out = errText(err)
			} else if cerr := check("nas:22", &net.TCPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 22}, keys.plain[0]); cerr != nil {
				out = errText(cerr)
			}
			cases = append(cases, khCase{Op: "check", In: []string{hx(content), "nas:22", "0"}, Out: out})
		}
	}
	for range 1000 {
		var b strings.Builder
		for range rng.IntN(4) {
			b.WriteString([]string{"nas", "127.0.0.1", "::1", "[", "]", ":", "22", "2222", "x", "[::1]", ""}[rng.IntN(11)])
		}
		a := b.String()
		cases = append(cases, khCase{Op: "normalize", In: []string{a}, Out: knownhosts.Normalize(a)})
		ki := rng.IntN(len(keys.plain))
		cases = append(cases, khCase{Op: "line", In: []string{a, strconv.Itoa(ki)}, Out: knownhosts.Line([]string{a}, keys.plain[ki])})
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for range 3000 {
		var b strings.Builder
		for range rng.IntN(14) {
			switch rng.IntN(12) {
			case 0:
				b.WriteByte('=')
			case 1:
				b.WriteByte("\r\n*-_ "[rng.IntN(5)])
			default:
				b.WriteByte(alphabet[rng.IntN(64)])
			}
		}
		out, err := base64.StdEncoding.DecodeString(b.String())
		res := hx(string(out))
		if err != nil {
			res = errText(err)
		}
		cases = append(cases, khCase{Op: "base64", In: []string{hx(b.String())}, Out: res})
	}

	f, err := os.Create("compare/knownhosts.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, c := range cases {
		// The file's name in errors is the temporary one: record it as the Rust names it.
		c.Out = strings.ReplaceAll(c.Out, file, "<known_hosts>")
		if err := enc.Encode(c); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d cases", len(cases))
}
