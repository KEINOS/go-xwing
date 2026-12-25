package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/KEINOS/go-xwing/xwing"
)

const (
	genName = "gen"
	encName = "enc"
	decName = "dec"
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
	if short != invoke(t, 0) || strings.Contains(short, "cmp ") ||
		!strings.Contains(invoke(t, 0, "--help"), "cmp alice.secret bob.secret") {
		t.Fatal("incorrect help")
	}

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
