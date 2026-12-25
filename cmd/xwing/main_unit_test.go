package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/KEINOS/go-xwing/xwing"
)

const (
	longHelp = "--help"
	genName  = "gen"
	encName  = "enc"
	decName  = "dec"
)

func invoke(t *testing.T, want int, args ...string) string {
	t.Helper()

	var out, diagnostic bytes.Buffer

	code := run(args, &out, &diagnostic)
	if code != want || (code == 0) != (diagnostic.Len() == 0) {
		t.Fatalf("exit %d, want %d: %s", code, want, diagnostic.String())
	}

	return out.String()
}

func TestExchange(t *testing.T) {
	t.Parallel()

	for _, names := range [][]string{{genName, encName, decName},
		{"keygen", "encapsulate", "decapsulate"}} {
		t.Run(names[0], func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			private, public := filepath.Join(dir, "bob.key"), filepath.Join(dir, "bob.pub")
			alice, bob := filepath.Join(dir, "alice.secret"), filepath.Join(dir, "bob.secret")
			packet := filepath.Join(dir, "alice.enc")

			invoke(t, 0, names[0], privateOut, private, publicOut, public)
			invoke(t, 0, names[1], publicIn, public, encOut, packet, secretOut, alice)
			invoke(t, 0, names[2], privateIn, private, encIn, packet, secretOut, bob)

			first, err := read(alice, xwing.SharedSecretSize)
			if err != nil {
				t.Fatal(err)
			}

			second, err := read(bob, xwing.SharedSecretSize)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatal("shared secrets differ or missing")
			}
		})
	}
}

func TestHelpAndUsage(t *testing.T) {
	t.Parallel()

	short := invoke(t, 0, "-h")
	long := invoke(t, 0, longHelp)

	if short != invoke(t, 0) || strings.Contains(short, "cmp ") ||
		!strings.Contains(long, "cmp alice.secret bob.secret") {
		t.Fatal("incorrect help")
	}

	for _, hint := range []string{"./-k", "Input symlinks", "within their directory"} {
		if !strings.Contains(long, hint) {
			t.Errorf("missing help text %q", hint)
		}
	}
}

func TestExtraHelpArguments(t *testing.T) {
	t.Parallel()

	for _, option := range []string{"-h", longHelp} {
		var out, diagnostic bytes.Buffer

		code := run([]string{option, "extra"}, &out, &diagnostic)
		if code != 2 || out.Len() != 0 || !strings.Contains(diagnostic.String(), option+" takes no arguments") {
			t.Errorf("xwing %s extra: exit %d, stdout %q, stderr %q", option, code, out.String(), diagnostic.String())
		}
	}
}

func TestInvalidUsage(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{"demo"},
		{genName, privateOut, "key"},
		{encName, "--label", "label"},
		{decName, privateIn, encIn, "a"},
		{genName, publicOut, "a", publicOut, "b"},
	} {
		invoke(t, 2, args...)
	}
}

func TestOutputConflict(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	private, public := filepath.Join(dir, "bob.key"), filepath.Join(dir, "bob.pub")
	invoke(t, 1, genName, privateOut, private, publicOut, filepath.Join(dir, "missing", "bob.pub"))
	invoke(t, 1, genName, privateOut, private, publicOut, private)

	_, err := os.Stat(private)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial key left behind")
	}

	invoke(t, 0, genName, privateOut, private, publicOut, public)
	invoke(t, 1, encName, publicIn, public, encOut, public, secretOut, filepath.Join(dir, "secret"))

	_, err = read(public, xwing.PublicKeySize)
	if err != nil {
		t.Fatal(err)
	}
}

func TestInvalidFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	private, public := filepath.Join(dir, "bob.key"), filepath.Join(dir, "bob.pub")
	packet, secret := filepath.Join(dir, "alice.enc"), filepath.Join(dir, "secret")

	invoke(t, 0, genName, privateOut, private, publicOut, public)
	invoke(t, 1, encName, publicIn, private, encOut, packet, secretOut, secret)
	invoke(t, 1, decName, privateIn, private, encIn, public, secretOut, secret)

	invalid := filepath.Join(dir, "invalid.pub")

	err := save(output{invalid, make([]byte, xwing.PublicKeySize)}, output{packet, make([]byte, xwing.CiphertextSize)})
	if err != nil {
		t.Fatal(err)
	}

	invoke(t, 1, encName, publicIn, invalid, encOut, filepath.Join(dir, "unused"), secretOut, secret)
	invoke(t, 1, decName, privateIn, private, encIn, packet, secretOut, secret)

	_, err = os.Stat(secret)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid input produced a secret")
	}
}

type failingReadCloser struct {
	io.Reader

	closeError error
}

func (f failingReadCloser) Close() error { return f.closeError }

func TestReadFromErrors(t *testing.T) {
	t.Parallel()

	readError := io.ErrUnexpectedEOF
	closeError := io.ErrClosedPipe
	input := failingReadCloser{Reader: iotest.ErrReader(readError), closeError: closeError}

	data, err := readFrom(input, "input", 32)
	if data != nil || !errors.Is(err, readError) || !errors.Is(err, closeError) {
		t.Fatalf("expected both read and close errors, got %v", err)
	}
}

func TestCommandHelpAndWriteFailure(t *testing.T) {
	t.Parallel()

	for _, arg := range []string{"-h", longHelp} {
		var out bytes.Buffer

		err := dispatch([]string{"gen", arg}, &out)
		if err != nil || !strings.Contains(out.String(), "Usage: xwing gen") {
			t.Fatalf("gen %s: output %q, error %v", arg, out.String(), err)
		}

		if strings.Contains(out.String(), "cmp alice.secret") != (arg == longHelp) {
			t.Fatalf("gen %s: incorrect detailed help", arg)
		}
	}

	err := help(errorWriter{}, "help")
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("help write error = %v", err)
	}
}

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestRelativeFileErrors(t *testing.T) {
	t.Chdir(t.TempDir())

	err := os.WriteFile("existing", []byte("original"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	data, err := read("missing-go-xwing-test-file", 1)
	if data != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: data %v, error %v", data, err)
	}

	err = decapsulate(paths{privateIn: "missing-go-xwing-test-file"})
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing private key: %v", err)
	}

	_, err = reserve(output{name: "existing", data: nil})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing output: %v", err)
	}
}

func TestMalformedPublicKeyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	public := filepath.Join(dir, "invalid.pub")
	encoded := make([]byte, xwing.PublicKeySize)

	encoded[0], encoded[1] = 0xff, 0xff

	err := os.WriteFile(public, encoded, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = encapsulate(paths{publicIn: public, encOut: filepath.Join(dir, "enc"), secretOut: filepath.Join(dir, "secret")})
	if err == nil || !strings.Contains(err.Error(), "parse public key: xwing: import ML-KEM public key") {
		t.Fatalf("malformed public key: %v", err)
	}

	for _, name := range []string{"enc", "secret"} {
		_, err = os.Stat(filepath.Join(dir, name))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected output %s: %v", name, err)
		}
	}
}

func TestCryptoErrorPropagation(t *testing.T) {
	t.Parallel()

	failure := io.ErrClosedPipe

	cases := []struct {
		name string
		call func() error
	}{
		{"generate", func() error { return saveGenerated(nil, nil, failure) }},
		{"read private key", func() error { return decapsulateWithKey(nil, nil, failure) }},
	}
	for _, testCase := range cases {
		err := testCase.call()
		if !errors.Is(err, failure) || !strings.Contains(err.Error(), testCase.name) {
			t.Fatalf("%s: %v", testCase.name, err)
		}
	}
}

type failedWrite struct{ io.WriteCloser }

func (f failedWrite) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSaveWriteFailureRemovesOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := filepath.Join(dir, "output")
	reserveFailure := func(item output) (destination, error) {
		dest, err := reserve(item)
		if err == nil {
			dest.file = failedWrite{dest.file}
		}

		return dest, err
	}

	err := saveWithReserve(reserveFailure, output{name: name, data: []byte("secret")})
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure: %v", err)
	}

	_, err = os.Stat(name)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("output remained after failed write: %v", err)
	}
}

// TestMainKeyPair exercises the process entry point. go test intercepts
// os.Exit(0). Never call main if the runner cannot intercept a clean exit.
func TestMainKeyPair(t *testing.T) {
	t.Chdir(t.TempDir())

	guard := flag.Lookup("test.paniconexit0")
	if guard == nil || guard.Value.String() != "true" {
		t.Fatal("run with go test or -test.paniconexit0")
	}

	original := os.Args

	t.Cleanup(func() { os.Args = original })

	os.Args = []string{"xwing", "gen", "--private-key-out", "bob.key", "--public-key-out", "bob.pub"}

	func() {
		defer func() {
			if got := recover(); got != "unexpected call to os.Exit(0) during test" {
				t.Fatalf("expected successful exit, got %v", got)
			}
		}()

		main()
	}()

	seed, err := os.ReadFile("bob.key")
	if err != nil {
		t.Fatal(err)
	}

	key, err := xwing.NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := os.ReadFile("bob.pub")
	if err != nil || !bytes.Equal(encoded, key.PublicKey().Bytes()) {
		t.Fatal("generated key pair does not match")
	}
}
