// Command go-xwing demonstrates a raw X-Wing KEM exchange.
//
//nolint:forbidigo // This command prints the result of the demonstration.
package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"

	"github.com/KEINOS/go-xwing/xwing"
)

var errSharedSecretMismatch = errors.New("X-Wing shared secrets do not match")

func main() {
	err := run()
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate recipient key: %w", err)
	}

	publicKey := recipient.PublicKey().Bytes()

	sender, err := xwing.NewPublicKey(publicKey)
	if err != nil {
		return fmt.Errorf("import recipient public key: %w", err)
	}

	senderSecret, ciphertext, err := sender.Encapsulate()
	if err != nil {
		return fmt.Errorf("encapsulate: %w", err)
	}

	recipientSecret, err := recipient.Decapsulate(ciphertext)
	if err != nil {
		return fmt.Errorf("decapsulate: %w", err)
	}

	if subtle.ConstantTimeCompare(senderSecret, recipientSecret) != 1 {
		return errSharedSecretMismatch
	}

	fmt.Printf("X-Wing OK (公開鍵 %d バイト、暗号文 %d バイト)\n", len(publicKey), len(ciphertext))

	return nil
}
