# go-xwing

**go-xwing is an experimental implementation of [X-Wing Draft -11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt) in pure Go.**

X-Wing combines ML-KEM-768 and X25519. For example, it lets Alice and Bob establish the same 32-byte shared secret without sending the secret to each other.

## Usage

Use Go 1.26.0 or later. The package uses only the Go standard library.

To try the package, save the example as `example.go` in the repository root.
Run `go run example.go` from that directory.

### Basic example

1. Bob generates a key pair and sends his public key to Alice.
2. Alice verifies that the public key belongs to Bob.
    - She uses it to create a shared secret and a ciphertext. She sends only the ciphertext to Bob.
3. Bob uses his private key and the ciphertext to recover the shared secret.

The example runs both roles in one process. It passes Bob's public key
directly to Alice so you can try the exchange without a network.

```go
package main

import (
	"crypto/subtle"
	"fmt"
	"log"

	"github.com/KEINOS/go-xwing/xwing"
)

func main() {
	// Bob keeps his private key and shares his public key.
	bob, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	publicKey := bob.PublicKey().Bytes()

	// Alice imports Bob's public key.
	bobPublic, err := xwing.NewPublicKey(publicKey)
	if err != nil {
		log.Fatal(err)
	}

	// Alice sends only the ciphertext to Bob.
	aliceSecret, ciphertext, err := bobPublic.Encapsulate()
	if err != nil {
		log.Fatal(err)
	}

	// Bob recovers the shared secret.
	bobSecret, err := bob.Decapsulate(ciphertext)
	if err != nil {
		log.Fatal(err)
	}

	// Compare the secrets locally for this example.
	fmt.Println("Shared secrets match:", subtle.ConstantTimeCompare(aliceSecret, bobSecret) == 1)
}
```

Expected output

```text
Shared secrets match: true
```

A successful `Decapsulate` call does not confirm that the secrets match
or that Alice sent the ciphertext.

See the [Go examples](xwing/xwing_example_test.go) for individual functions and methods.

### Command line

To try the exchange with files, install the CLI from the repository root.
The help text includes the commands for Alice and Bob.

```sh
go install ./cmd/xwing
xwing --help
```

## License

[MIT](LICENSE) © 2026 KEINOS and go-xwing contributors
