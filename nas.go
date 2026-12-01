// Package nas administers the NAS as its "automation" admin account, whose password
// is in OpenBao (secret/nas/automation) and never typed or printed.
//
// It is public because the nas command, router and homesvc are in their own
// repositories (romaine-life/nas, romaine-life/router, romaine-life/homesvc; AHT-254),
// and nascred signs logons in with it.
package nas

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	authclient "forgejo.romaine.life/romaine-life/auth-client"
	"forgejo.romaine.life/romaine-life/netclient"
)

const (
	Host = "nas" // by name, never the IP (the router's DHCP reservation)
	dsm  = "https://nas.home.romaine.life:5001/webapi/entry.cgi"
)

// passwordTimeout bounds Password's OpenBao read.
const passwordTimeout = 30 * time.Second

// Password reads the automation account's password from OpenBao with this PC's
// device key, as PasswordContext does, within passwordTimeout. No Azure sign-in:
// a home PC needs none (the home profile's topics/azure.md).
func Password() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), passwordTimeout)
	defer cancel()
	return PasswordContext(ctx)
}

// baoRead is OpenBao's read; a variable so tests can answer for it.
var baoRead = func(ctx context.Context, path string, out *bytes.Buffer) error {
	return authclient.BaoRequest(ctx, "GET", path, nil, out)
}

// PasswordContext reads the automation account's password from OpenBao
// (secret/nas/automation) with this PC's device key.
func PasswordContext(ctx context.Context) (string, error) {
	var b bytes.Buffer
	if err := baoRead(ctx, "secret/data/nas/automation", &b); err != nil {
		return "", fmt.Errorf("reading secret/nas/automation from OpenBao: %w", err)
	}
	var out struct {
		Data struct{ Data struct{ Password string } }
	}
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		return "", fmt.Errorf("OpenBao's answer for secret/nas/automation: %w", err)
	}
	if out.Data.Data.Password == "" {
		return "", fmt.Errorf("OpenBao secret/nas/automation has no password")
	}
	return out.Data.Data.Password, nil
}

// sshNoise is what OpenSSH and sudo print on every call: the post-quantum key
// exchange warning and sudo's first-use lecture.
var sshNoise = []string{
	"post-quantum", "openssh.com/pq", "may need to be upgraded", "store now, decrypt later",
	"usual lecture", "boils down to", "Respect the privacy", "Think before you type", "great power",
}

// Clean drops sshNoise lines.
func Clean(r io.Reader, w io.Writer) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		noisy := false
		for _, n := range sshNoise {
			if strings.Contains(line, n) {
				noisy = true
				break
			}
		}
		if !noisy {
			fmt.Fprintln(w, line)
		}
	}
}

// Sudo runs command as root on the NAS over the nas-admin SSH alias, sudo fed the
// password on stdin. Only command's first word runs under sudo, as with sudo itself.
func Sudo(command string, out io.Writer) error {
	pw, err := Password()
	if err != nil {
		return err
	}
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", "nas-admin", "sudo -S -p '' "+command)
	cmd.Stdin = strings.NewReader(pw + "\n")
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	Clean(&buf, out)
	return err
}

// Session is a DSM web API session.
type Session struct {
	sid, token string
	client     *http.Client
}

func Login() (*Session, error) {
	pw, err := Password()
	if err != nil {
		return nil, err
	}
	s := &Session{client: netclient.Client()}
	var login struct {
		Success bool
		Data    struct{ Sid, Synotoken string }
		Error   struct{ Code int }
	}
	if err := s.post(url.Values{
		"api": {"SYNO.API.Auth"}, "version": {"7"}, "method": {"login"}, "account": {"automation"},
		"passwd": {pw}, "format": {"sid"}, "enable_syno_token": {"yes"}, "session": {"automation"},
	}, &login); err != nil {
		return nil, err
	}
	if !login.Success {
		return nil, fmt.Errorf("DSM login failed: %d", login.Error.Code)
	}
	s.sid, s.token = login.Data.Sid, login.Data.Synotoken
	return s, nil
}

// Call runs one API method; params' values go as given (DSM wants them
// JSON-encoded: name='"tools"').
func (s *Session) Call(api, version, method string, params map[string]string) (json.RawMessage, error) {
	v := url.Values{"api": {api}, "version": {version}, "method": {method}, "_sid": {s.sid}}
	for k, p := range params {
		v.Set(k, p)
	}
	var out json.RawMessage
	err := s.post(v, &out)
	return out, err
}

func (s *Session) Logout() {
	s.Call("SYNO.API.Auth", "7", "logout", map[string]string{"session": "automation"})
}

func (s *Session) post(v url.Values, out any) error {
	req, err := http.NewRequest("POST", dsm, strings.NewReader(v.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if s.token != "" {
		req.Header.Set("X-SYNO-TOKEN", s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DSM: HTTP %d", resp.StatusCode)
	}
	return json.Unmarshal(b, out)
}

// ParseParams reads key=value arguments.
func ParseParams(args []string) (map[string]string, error) {
	m := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%q is not key=value", a)
		}
		m[k] = v
	}
	return m, nil
}

// HomeDir is the user's home, for ~/.ssh.
func HomeDir() string {
	h, _ := os.UserHomeDir()
	return h
}
