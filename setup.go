package nas

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// sshAddr is where authorize signs in: the NAS's SSH. A variable so the side-by-side
// test (side_by_side_test.go) can point it at a throwaway server.
var sshAddr = Host + ":22"

const sshConfigEntry = `
Host nas-admin
  HostName nas
  User automation
  IdentityFile ~/.ssh/nas_automation
  IdentitiesOnly yes
`

// SetupMachine gives this PC the automation account's SSH key and the nas-admin
// host alias, and trusts the NAS's git repos. It signs in once with the password
// from OpenBao, so nothing is typed. Each step is skipped when already done.
func SetupMachine(log io.Writer) error {
	sshDir := filepath.Join(HomeDir(), ".ssh")
	key := filepath.Join(sshDir, "nas_automation")
	if _, err := os.Stat(key); errors.Is(err, os.ErrNotExist) {
		host, _ := os.Hostname()
		gen := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "automation@NelsonNAS ("+host+")", "-f", key)
		gen.Stdout, gen.Stderr = log, log
		if err := gen.Run(); err != nil {
			return fmt.Errorf("ssh-keygen: %w", err)
		}
		fmt.Fprintln(log, "made", key)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return err
	}
	if err := authorize(strings.TrimSpace(string(pub)), filepath.Join(sshDir, "known_hosts")); err != nil {
		return err
	}

	cfg := filepath.Join(sshDir, "config")
	b, _ := os.ReadFile(cfg)
	if !hasHost(string(b), "nas-admin") {
		f, err := os.OpenFile(cfg, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(sshConfigEntry)
		f.Close()
		if err != nil {
			return err
		}
		fmt.Fprintln(log, "added Host nas-admin to", cfg)
	}

	const trust = "%(prefix)///NelsonNAS/files/*"
	have, _ := exec.Command("git", "config", "--global", "--get-all", "safe.directory").Output()
	if !strings.Contains(string(have), "//NelsonNAS/files/*") {
		if err := exec.Command("git", "config", "--global", "--add", "safe.directory", trust).Run(); err != nil {
			return fmt.Errorf("git safe.directory: %w", err)
		}
		fmt.Fprintln(log, "git trusts", trust)
	}

	check := exec.Command("ssh", "-o", "BatchMode=yes", "nas-admin", "echo nas-admin ok: $(whoami)")
	var out strings.Builder
	check.Stdout, check.Stderr = &out, &out
	err = check.Run()
	Clean(strings.NewReader(out.String()), log)
	return err
}

func hasHost(config, name string) bool {
	for _, line := range strings.Split(config, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.EqualFold(f[0], "Host") {
			for _, h := range f[1:] {
				if h == name {
					return true
				}
			}
		}
	}
	return false
}

// authorize appends pub to automation's authorized_keys unless it's there, signing
// in by password. An unknown host key is added to known_hosts (accept-new); a
// changed one is refused.
func authorize(pub, knownHostsFile string) error {
	pw, err := Password()
	if err != nil {
		return err
	}
	if f, err := os.OpenFile(knownHostsFile, os.O_CREATE|os.O_RDONLY, 0o600); err == nil {
		f.Close()
	}
	known, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return err
	}
	acceptNew := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := known(hostname, remote, key)
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) && len(ke.Want) == 0 {
			f, ferr := os.OpenFile(knownHostsFile, os.O_APPEND|os.O_WRONLY, 0o600)
			if ferr != nil {
				return ferr
			}
			defer f.Close()
			_, ferr = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key))
			return ferr
		}
		return err
	}
	client, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
		User:            "automation",
		Auth:            []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: acceptNew,
	})
	if err != nil {
		return fmt.Errorf("ssh automation@%s by password: %w", Host, err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(pub + "\n")
	// The key arrives on stdin, so nothing in it is parsed by the NAS's shell.
	const script = `mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh" && read -r key && ` +
		`{ grep -qxF "$key" "$HOME/.ssh/authorized_keys" 2>/dev/null || echo "$key" >> "$HOME/.ssh/authorized_keys"; } && ` +
		`chmod 600 "$HOME/.ssh/authorized_keys"`
	if out, err := sess.CombinedOutput(script); err != nil {
		return fmt.Errorf("adding the key on the NAS: %w: %s", err, out)
	}
	return nil
}
