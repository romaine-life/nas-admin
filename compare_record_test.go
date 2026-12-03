package nas

// Records the Go package's answers into compare/cases.jsonl, for the Rust crate's test
// (rust/tests/compare.rs) to check: Clean over generated SSH output, its long-line
// limit, ParseParams, hasHost, PasswordContext over OpenBao answers and read errors, DSM
// forms as url.Values encodes them, DSM's login and call answers decoded as Login and
// Call decode them, and strconv.Quote, which the errors use. It runs only when
// NAS_ADMIN_RECORD is set:
//
//	NAS_ADMIN_RECORD=1 go test -run TestRecordForRust .

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type recCase struct {
	Op  string   `json:"op"`
	In  []string `json:"in"`
	N   int      `json:"n,omitempty"`
	Out string   `json:"out"`
}

func hx(s string) string { return hex.EncodeToString([]byte(s)) }

func errText(err error) string {
	if err == nil {
		return ""
	}
	return "error: " + err.Error()
}

// fnv is FNV-1a 64 over b, for answers too long to keep.
func fnv(b []byte) string {
	h := uint64(14695981039346656037)
	for _, c := range b {
		h ^= uint64(c)
		h *= 1099511628211
	}
	return fmt.Sprintf("%d:%016x", len(b), h)
}

var recPieces = []string{
	"a", "b", "x", "=", "==", " ", "  ", "\t", "\n", "\n", "\r\n", "\r", "\"", "\\", "é", "ſ", "K", " ", "\u0085",
	"\x00", "\x07", "\x1b", "\x7f", "😀", "​", "\xff", "\xc3", "Host", "host", "HOST", "Hoſt", "nas-admin",
	"post-quantum", "openssh.com/pq", "usual lecture", "great power", "store now, decrypt later", "sudo", "+", "&",
	"%", "/", "~", "-", "_", ".", "[\"real_path\"]", "\"tools\"",
}

func recText(rng *rand.Rand, most int) string {
	var b strings.Builder
	for range rng.IntN(most + 1) {
		b.WriteString(recPieces[rng.IntN(len(recPieces))])
	}
	return b.String()
}

var recAnswers = []string{
	`{"data":{"data":{"password":"pw"}}}`, `{"Data":{"DATA":{"PASSWORD":"pw2"}}}`, `{"data":{"data":{"password":""}}}`,
	`{"data":{"data":{}}}`, `{"data":{"data":null}}`, `{"data":null}`, `null`, `{}`, `[]`, `"x"`, ``, `{`, `{"data":`,
	`{"data":{"data":{"password":7}}}`, `{"data":{"data":{"password":"a","password":"b"}}}`,
	`{"data":{"data":{"passwoRd":"c"}},"extra":[1,2]}`, `{"data":{"data":{"password":"é\ud800"}}} `,
	`{"data":{"data":{"password":"p"}}} junk`, `{"data":[],"x":1}`, `{"data":{"data":{"password":"p","pass":1}}}`,
	`{"data":{"data":{"password":"\x"}}}`, ` {"data":{"data":{"password":"sp"}}}`, `{"data":{"data":{"password":true}}}`,
	`{"data":{"data":{"password":null}}}`, `{"data":{"data":{"password":"ok"}},"data":{"data":{}}}`,
}

var recDSM = []string{
	`{"success":true,"data":{"sid":"S1","synotoken":"T1"}}`, `{"success":false,"error":{"code":400}}`,
	`{"Success":true,"Data":{"SID":"s","SynoToken":"t"}}`, `{"success":"yes"}`, `{"success":true,"error":{"code":"x"}}`,
	`{"success":false,"error":{"code":1e3}}`, `{"success":false,"error":{"code":-5}}`, ``, `{`, `null`, `[]`,
	` {"success":true,"data":{}} `, `{"success":true}trailing`, `"text"`, `{"success":true,"data":{"sid":null}}`,
	"\n\t{\"data\":{\"shares\":[]},\"success\":true}\r\n", `{"error":{"code":119},"success":false}`, `7`, ` [1, 2] `,
}

func TestRecordForRust(t *testing.T) {
	if os.Getenv("NAS_ADMIN_RECORD") == "" {
		t.Skip("NAS_ADMIN_RECORD is not set")
	}
	rng := rand.New(rand.NewPCG(86, 83))
	var cases []recCase
	add := func(c recCase) { cases = append(cases, c) }

	for range 3000 {
		var in strings.Builder
		for range rng.IntN(6) {
			in.WriteString(recText(rng, 5))
			if rng.IntN(4) > 0 {
				in.WriteString([]string{"\n", "\r\n"}[rng.IntN(2)])
			}
		}
		var out strings.Builder
		Clean(strings.NewReader(in.String()), &out)
		add(recCase{Op: "clean", In: []string{hx(in.String())}, Out: hx(out.String())})
	}
	for _, n := range []int{1<<20 - 2, 1<<20 - 1, 1 << 20, 1<<20 + 1} {
		for _, tail := range []string{"\nafter\n", "", "\r\nafter"} {
			var out bytes.Buffer
			Clean(strings.NewReader(strings.Repeat("x", n)+tail), &out)
			add(recCase{Op: "clean_long", In: []string{hx(tail)}, N: n, Out: fnv(out.Bytes())})
		}
	}

	for range 2000 {
		var args []string
		for range rng.IntN(4) {
			args = append(args, recText(rng, 4))
		}
		m, err := ParseParams(args)
		var kv []string
		for k, v := range m {
			kv = append(kv, hx(k)+"="+hx(v))
		}
		sort.Strings(kv)
		in := make([]string, len(args))
		for i, a := range args {
			in[i] = hx(a)
		}
		out := strings.Join(kv, ",")
		if err != nil {
			out = errText(err)
		}
		add(recCase{Op: "params", In: in, Out: out})
	}

	for range 2000 {
		var cfg strings.Builder
		for range rng.IntN(5) {
			cfg.WriteString(recText(rng, 6))
			cfg.WriteString("\n")
		}
		name := []string{"nas-admin", "nas", "x", "", "a=b"}[rng.IntN(5)]
		add(recCase{Op: "has_host", In: []string{hx(cfg.String()), hx(name)}, Out: strconv.FormatBool(hasHost(cfg.String(), name))})
	}

	old := baoRead
	defer func() { baoRead = old }()
	answers := append([]string{}, recAnswers...)
	for range 500 {
		answers = append(answers, `{"data":{"data":{"password":`+strconv.Quote(recText(rng, 4))+`}}}`)
	}
	for _, a := range answers {
		for _, readErr := range []string{"", "device_not_registered"} {
			baoRead = func(_ context.Context, path string, out *bytes.Buffer) error {
				if path != "secret/data/nas/automation" {
					return fmt.Errorf("asked for %s", path)
				}
				out.WriteString(a)
				if readErr != "" {
					return errors.New(readErr)
				}
				return nil
			}
			pw, err := PasswordContext(context.Background())
			out := hx(pw)
			if err != nil {
				out = errText(err)
			}
			add(recCase{Op: "password", In: []string{hx(a), readErr}, Out: out})
		}
	}

	for range 2000 {
		v := url.Values{}
		var in []string
		for range rng.IntN(5) {
			k, x := recText(rng, 3), recText(rng, 3)
			v.Set(k, x)
			in = append(in, hx(k), hx(x))
		}
		add(recCase{Op: "encode", In: in, Out: v.Encode()})
	}

	dsm := append([]string{}, recDSM...)
	for range 300 {
		dsm = append(dsm, fmt.Sprintf(`{"success":%t,"data":{"sid":%q,"synotoken":%q},"error":{"code":%d}}`,
			rng.IntN(2) == 0, recText(rng, 3), recText(rng, 3), rng.IntN(1000)-10))
	}
	for _, b := range dsm {
		// Login's decoding, with nas.go's type.
		var login struct {
			Success bool
			Data    struct{ Sid, Synotoken string }
			Error   struct{ Code int }
		}
		out := ""
		if err := json.Unmarshal([]byte(b), &login); err != nil {
			out = errText(err)
		} else if !login.Success {
			out = errText(fmt.Errorf("DSM login failed: %d", login.Error.Code))
		} else {
			out = hx(login.Data.Sid) + "," + hx(login.Data.Synotoken)
		}
		add(recCase{Op: "login_answer", In: []string{hx(b)}, Out: out})
		// Call's decoding, into a json.RawMessage.
		var raw json.RawMessage
		out = ""
		if err := json.Unmarshal([]byte(b), &raw); err != nil {
			out = errText(err)
		} else {
			out = hx(string(raw))
		}
		add(recCase{Op: "call_answer", In: []string{hx(b)}, Out: out})
	}

	for range 2000 {
		s := recText(rng, 4)
		add(recCase{Op: "quote", In: []string{hx(s)}, Out: strconv.Quote(s)})
	}

	f, err := os.Create("compare/cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, c := range cases {
		if err := enc.Encode(c); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d cases", len(cases))
}
