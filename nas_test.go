package nas

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	in := "** WARNING: connection is not using a post-quantum key exchange algorithm.\n" +
		"** This session may be vulnerable to \"store now, decrypt later\" attacks.\n" +
		"real output\n" +
		"We trust you have received the usual lecture from the local System\n" +
		"last line\n"
	var out strings.Builder
	Clean(strings.NewReader(in), &out)
	if out.String() != "real output\nlast line\n" {
		t.Fatalf("%q", out.String())
	}
}

func TestParseParams(t *testing.T) {
	m, err := ParseParams([]string{`name="tools"`, `additional=["real_path"]`})
	if err != nil || m["name"] != `"tools"` || m["additional"] != `["real_path"]` {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ParseParams([]string{"novalue"}); err == nil {
		t.Fatal("accepted")
	}
}

func TestHasHost(t *testing.T) {
	cfg := "Host nas\n  HostName nas\n\nHost nas-admin other\n  User automation\n"
	if !hasHost(cfg, "nas-admin") || hasHost(cfg, "nas-ad") || !hasHost(cfg, "other") {
		t.Fatal("hasHost")
	}
}

func TestPasswordContext(t *testing.T) {
	old := baoRead
	defer func() { baoRead = old }()
	var asked string
	baoRead = func(_ context.Context, path string, out *bytes.Buffer) error {
		asked = path
		out.WriteString(`{"data":{"data":{"password":"fixture-pw"}}}`)
		return nil
	}
	pw, err := PasswordContext(context.Background())
	if err != nil || pw != "fixture-pw" || asked != "secret/data/nas/automation" {
		t.Fatalf("%q %v %q", pw, err, asked)
	}
	baoRead = func(context.Context, string, *bytes.Buffer) error { return errors.New("device_not_registered") }
	if _, err := PasswordContext(context.Background()); err == nil || !strings.Contains(err.Error(), "device_not_registered") {
		t.Fatalf("%v", err)
	}
	baoRead = func(_ context.Context, _ string, out *bytes.Buffer) error {
		out.WriteString(`{"data":{"data":{}}}`)
		return nil
	}
	if _, err := PasswordContext(context.Background()); err == nil {
		t.Fatal("an empty password passed")
	}
}
