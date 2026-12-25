package xwing_test

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"log"

	"github.com/KEINOS/go-xwing/xwing"
)

func Example() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	// The recipient publishes the public key through an authenticated channel.
	sender, err := xwing.NewPublicKey(recipient.PublicKey().Bytes())
	if err != nil {
		log.Fatal(err)
	}

	senderSecret, ciphertext, err := sender.Encapsulate()
	if err != nil {
		log.Fatal(err)
	}

	// Only the ciphertext is sent to the recipient.
	recipientSecret, err := recipient.Decapsulate(ciphertext)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Shared secrets match:", subtle.ConstantTimeCompare(senderSecret, recipientSecret) == 1)
	// Output: Shared secrets match: true
}

func ExampleGenerateKey() {
	key, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(len(key.PublicKey().Bytes()))
	// Output: 1216
}

func ExampleNewPrivateKey() {
	original, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	// Keep the exported seed secret when storing or migrating the key.
	seed := original.Bytes()

	restored, err := xwing.NewPrivateKey(seed)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(bytes.Equal(restored.PublicKey().Bytes(), original.PublicKey().Bytes()))
	// Output: true
}

func ExampleNewPublicKey() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	encoded := recipient.PublicKey().Bytes()

	peerKey, err := xwing.NewPublicKey(encoded)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(len(peerKey.Bytes()))
	// Output: 1216
}

func ExamplePrivateKey_Bytes() {
	key, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	// Bytes returns secret material. Print only its length here.
	seed := key.Bytes()
	fmt.Println(len(seed))
	// Output: 32
}

func ExamplePrivateKey_PublicKey() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	publicKey := recipient.PublicKey()
	fmt.Println(len(publicKey.Bytes()))
	// Output: 1216
}

func ExamplePublicKey_Bytes() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	// Send this encoding when distributing the public key.
	encoded := recipient.PublicKey().Bytes()
	fmt.Println(len(encoded))
	// Output: 1216
}

func ExamplePublicKey_Encapsulate() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	secret, ciphertext, err := recipient.PublicKey().Encapsulate()
	if err != nil {
		log.Fatal(err)
	}

	// Keep secret local and send ciphertext to the recipient.
	fmt.Println(len(secret), len(ciphertext))
	// Output: 32 1120
}

func ExamplePrivateKey_Decapsulate() {
	recipient, err := xwing.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}

	senderSecret, ciphertext, err := recipient.PublicKey().Encapsulate()
	if err != nil {
		log.Fatal(err)
	}

	recipientSecret, err := recipient.Decapsulate(ciphertext)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(subtle.ConstantTimeCompare(senderSecret, recipientSecret) == 1)
	// Output: true
}
