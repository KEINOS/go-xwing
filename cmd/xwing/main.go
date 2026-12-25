// Command xwing exchanges shared secrets using X-Wing Draft -11.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/KEINOS/go-xwing/xwing"
)

const overview = `xwing — experimental implementation of X-Wing Draft -11

Usage: xwing <command> [options]
  gen  (keygen)       Generate a private key and a public key
  enc  (encapsulate)  Create a shared secret and an encapsulation for the key owner
  dec  (decapsulate)  Recover a shared secret using the private key

Use xwing <command> -h for arguments or xwing --help for a complete example.
`

const details = `
Use raw binary files. All paths are required. Outputs must be new files.
Keep private keys and shared secrets private. Exchange only the public key
and the encapsulation (KEM ciphertext). Verify the public key's origin.

Try this in a new, private directory (POSIX shell). Files remain on disk.

# Bob gives bob.pub to Alice.
xwing gen --private-key-out bob.key --public-key-out bob.pub &&
# Alice sends alice.enc to Bob and keeps alice.secret.
xwing enc --public-key-in bob.pub --encapsulation-out alice.enc --shared-secret-out alice.secret &&
# Bob uses his private key and alice.enc to recover the shared secret.
xwing dec --private-key-in bob.key --encapsulation-in alice.enc --shared-secret-out bob.secret &&
# Compare locally for this example only.
cmp alice.secret bob.secret && echo "Shared secrets match"

This KEM does not encrypt messages or authenticate the sender.
A successful dec operation alone does not confirm that the secrets match.
`

const (
	privateOut = "--private-key-out"
	publicOut  = "--public-key-out"
	publicIn   = "--public-key-in"
	privateIn  = "--private-key-in"
	encOut     = "--encapsulation-out"
	encIn      = "--encapsulation-in"
	secretOut  = "--shared-secret-out"
)

type paths map[string]string

type command struct {
	name    string
	options []string
	execute func(paths) error
}

func lookup(name string) (command, bool) {
	switch name {
	case "gen", "keygen":
		return command{"gen", []string{privateOut, publicOut}, generate}, true
	case "enc", "encapsulate":
		return command{"enc", []string{publicIn, encOut, secretOut}, encapsulate}, true
	case "dec", "decapsulate":
		return command{"dec", []string{privateIn, encIn, secretOut}, decapsulate}, true
	default:
		var empty command

		return empty, false
	}
}

func (cmd command) usage() string {
	return "Usage: xwing " + cmd.name + " " + strings.Join(cmd.options, " FILE ") + " FILE\n"
}

var errUsage = errors.New("invalid arguments")

func (cmd command) parse(args []string) (paths, error) {
	files := make(paths)

	for len(args) > 0 {
		option, value, inline := strings.Cut(args[0], "=")
		args = args[1:]

		if !slices.Contains(cmd.options, option) || files[option] != "" {
			return nil, fmt.Errorf("%w: unknown or repeated option %q", errUsage, option)
		}

		if !inline && len(args) > 0 {
			value, args = args[0], args[1:]
		}

		if value == "" || strings.HasPrefix(value, "-") {
			return nil, fmt.Errorf("%w: expected a file after %s", errUsage, option)
		}

		files[option] = value
	}

	for _, option := range cmd.options {
		if files[option] == "" {
			return nil, fmt.Errorf("%w: missing %s", errUsage, option)
		}
	}

	return files, nil
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, diagnostic io.Writer) int {
	err := dispatch(args, out)
	if err == nil {
		return 0
	}

	_, _ = fmt.Fprintln(diagnostic, "xwing:", err)
	if errors.Is(err, errUsage) {
		const usageError = 2

		return usageError
	}

	return 1
}

func dispatch(args []string, out io.Writer) error {
	if len(args) == 0 || slices.Equal(args, []string{"-h"}) {
		return help(out, overview)
	}

	if slices.Equal(args, []string{"--help"}) {
		return help(out, overview+details)
	}

	cmd, ok := lookup(args[0])
	if !ok {
		return fmt.Errorf("%w: unknown command %q (see xwing -h)", errUsage, args[0])
	}

	if len(args[1:]) == 1 {
		switch args[1] {
		case "-h":
			return help(out, cmd.usage())
		case "--help":
			return help(out, cmd.usage()+details)
		}
	}

	files, err := cmd.parse(args[1:])
	if err != nil {
		return fmt.Errorf("%w\n%s", err, strings.TrimSpace(cmd.usage()))
	}

	return cmd.execute(files)
}

func help(out io.Writer, message string) error {
	_, err := io.WriteString(out, message)
	if err != nil {
		return fmt.Errorf("write help: %w", err)
	}

	return nil
}

func generate(files paths) error {
	key, err := xwing.GenerateKey()

	return saveGenerated(files, key, err)
}

func saveGenerated(files paths, key *xwing.PrivateKey, err error) error {
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	return save(output{files[privateOut], key.Bytes()}, output{files[publicOut], key.PublicKey().Bytes()})
}

func encapsulate(files paths) error {
	encoded, err := read(files[publicIn], xwing.PublicKeySize)
	if err != nil {
		return err
	}

	key, err := xwing.NewPublicKey(encoded)
	if err != nil {
		return fmt.Errorf("read public key: %w", err)
	}

	secret, ciphertext, err := key.Encapsulate()
	if err != nil {
		return fmt.Errorf("encapsulate: %w", err)
	}

	return save(output{files[secretOut], secret}, output{files[encOut], ciphertext})
}

func decapsulate(files paths) error {
	seed, err := read(files[privateIn], xwing.PrivateKeySize)
	if err != nil {
		return err
	}

	key, err := xwing.NewPrivateKey(seed)

	return decapsulateWithKey(files, key, err)
}

func decapsulateWithKey(files paths, key *xwing.PrivateKey, err error) error {
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}

	ciphertext, err := read(files[encIn], xwing.CiphertextSize)
	if err != nil {
		return err
	}

	secret, err := key.Decapsulate(ciphertext)
	if err != nil {
		return fmt.Errorf("decapsulate: %w", err)
	}

	return save(output{files[secretOut], secret})
}
