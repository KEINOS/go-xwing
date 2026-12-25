// Package xwing implements the X-Wing KEM from draft-connolly-cfrg-xwing-kem-11.
//
// X-Wing combines ML-KEM-768 and X25519 to establish a 32-byte shared secret.
package xwing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"slices"
)

const (
	// PrivateKeySize is the size of an encoded private key seed.
	PrivateKeySize = 32
	// PublicKeySize is the size of an encoded public key.
	PublicKeySize = mlkem.EncapsulationKeySize768 + x25519Size
	// CiphertextSize is the size of an encapsulation ciphertext.
	CiphertextSize = mlkem.CiphertextSize768 + x25519Size
	// SharedSecretSize is the size of a shared secret.
	SharedSecretSize = 32
)

const (
	// x25519Size is the size of an X25519 scalar, point, and shared secret.
	x25519Size = 32
	// xwingLabel is the domain separator ("\.//^\") that the draft appends
	// to the combiner input.
	xwingLabel = "\\.//^\\"
	// combinerInputSize is the length of
	// ML-KEM secret || X25519 secret || X25519 ciphertext || X25519 public key || label.
	combinerInputSize = mlkem.SharedKeySize + 3*x25519Size + len(xwingLabel)
)

var (
	errPrivateKey = errors.New("xwing: invalid private key")
	errPublicKey  = errors.New("xwing: invalid public key")
	errCiphertext = errors.New("xwing: invalid ciphertext length")
)

// PublicKey is an immutable X-Wing encapsulation key.
//
// Its encoding is the ML-KEM-768 encapsulation key followed by the X25519
// public key.
type PublicKey struct {
	mlkemKey  *mlkem.EncapsulationKey768
	x25519Key *ecdh.PublicKey
}

// PrivateKey is an immutable X-Wing decapsulation key.
//
// Only the 32-byte seed is encoded. Both component keys are derived from it.
type PrivateKey struct {
	seed      [PrivateKeySize]byte
	mlkemKey  *mlkem.DecapsulationKey768
	x25519Key *ecdh.PrivateKey
	public    PublicKey
}

// GenerateKey creates a private key using the system CSPRNG.
func GenerateKey() (*PrivateKey, error) {
	return generateKey(rand.Reader)
}

// generateKey creates a private key from a seed read from random.
func generateKey(random io.Reader) (*PrivateKey, error) {
	var seed [PrivateKeySize]byte

	_, err := io.ReadFull(random, seed[:])
	if err != nil {
		return nil, fmt.Errorf("xwing: generate key seed: %w", err)
	}

	return NewPrivateKey(seed[:])
}

// NewPrivateKey reconstructs a private key from its 32-byte secret seed.
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != PrivateKeySize {
		return nil, errPrivateKey
	}

	// The seed expands into an ML-KEM seed followed by an X25519 scalar.
	expanded := sha3.SumSHAKE256(seed, mlkem.SeedSize+x25519Size)
	mlkemSeed, x25519Seed := expanded[:mlkem.SeedSize], expanded[mlkem.SeedSize:]

	return privateKeyFromComponents(seed, mlkemSeed, x25519Seed)
}

// privateKeyFromComponents builds a private key from the expanded seeds of
// its component keys. seed is the original seed, kept for Bytes.
func privateKeyFromComponents(seed, mlkemSeed, x25519Seed []byte) (*PrivateKey, error) {
	mlkemKey, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ML-KEM private key: %w", err)
	}

	x25519Key, err := ecdh.X25519().NewPrivateKey(x25519Seed)
	if err != nil {
		return nil, fmt.Errorf("xwing: import X25519 private key: %w", err)
	}

	return &PrivateKey{
		seed:      [PrivateKeySize]byte(seed),
		mlkemKey:  mlkemKey,
		x25519Key: x25519Key,
		public: PublicKey{
			mlkemKey:  mlkemKey.EncapsulationKey(),
			x25519Key: x25519Key.PublicKey(),
		},
	}, nil
}

// NewPublicKey parses an encoded X-Wing public key and validates its ML-KEM component.
// A low-order X25519 public key passes parsing. [PublicKey.Encapsulate]
// rejects it when the X25519 shared secret is all zero.
func NewPublicKey(encoded []byte) (*PublicKey, error) {
	if len(encoded) != PublicKeySize {
		return nil, errPublicKey
	}

	mlkemEncoded := encoded[:mlkem.EncapsulationKeySize768]
	x25519Encoded := encoded[mlkem.EncapsulationKeySize768:]

	return publicKeyFromComponents(mlkemEncoded, x25519Encoded)
}

// publicKeyFromComponents parses the encoded ML-KEM and X25519 public keys.
func publicKeyFromComponents(mlkemEncoded, x25519Encoded []byte) (*PublicKey, error) {
	mlkemKey, err := mlkem.NewEncapsulationKey768(mlkemEncoded)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ML-KEM public key: %w", err)
	}

	x25519Key, err := ecdh.X25519().NewPublicKey(x25519Encoded)
	if err != nil {
		return nil, fmt.Errorf("xwing: import X25519 public key: %w", err)
	}

	return &PublicKey{mlkemKey: mlkemKey, x25519Key: x25519Key}, nil
}

// PublicKey returns a copy of the corresponding public key, or nil for an invalid receiver.
func (k *PrivateKey) PublicKey() *PublicKey {
	if !k.isValid() {
		return nil
	}

	// Return a copy so that callers cannot replace the private key's public half.
	public := k.public

	return &public
}

// Bytes returns a copy of the secret seed, or nil for an invalid receiver.
func (k *PrivateKey) Bytes() []byte {
	if !k.isValid() {
		return nil
	}

	return bytes.Clone(k.seed[:])
}

// Bytes returns an encoded copy of the public key, or nil for an invalid receiver.
func (k *PublicKey) Bytes() []byte {
	if !k.isValid() {
		return nil
	}

	return slices.Concat(k.mlkemKey.Bytes(), k.x25519Key.Bytes())
}

// Encapsulate uses the system CSPRNG and returns the shared secret first,
// followed by its ciphertext. It returns an error if the X25519 shared
// secret is all zero.
func (k *PublicKey) Encapsulate() ([]byte, []byte, error) {
	if !k.isValid() {
		return nil, nil, errPublicKey
	}

	return k.encapsulate(ecdh.X25519().GenerateKey(rand.Reader))
}

// isValid reports whether k was created by this package and not left as
// a nil pointer or zero value.
func (k *PublicKey) isValid() bool {
	return k != nil && k.x25519Key != nil
}

// encapsulate takes the result of ephemeral key generation directly so that
// tests can inject a key generation failure.
func (k *PublicKey) encapsulate(ephemeral *ecdh.PrivateKey, err error) ([]byte, []byte, error) {
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: generate ephemeral key: %w", err)
	}

	mlkemSecret, mlkemCiphertext := k.mlkemKey.Encapsulate()

	return k.finishEncapsulation(ephemeral, mlkemSecret, mlkemCiphertext)
}

// finishEncapsulation completes the X25519 half and combines both halves.
// It is deterministic, which lets tests check the draft's test vectors.
func (k *PublicKey) finishEncapsulation(
	ephemeral *ecdh.PrivateKey, mlkemSecret, mlkemCiphertext []byte,
) ([]byte, []byte, error) {
	x25519Secret, err := ephemeral.ECDH(k.x25519Key)
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: encapsulate X25519: %w", err)
	}

	x25519Ciphertext := ephemeral.PublicKey().Bytes()

	secret := combineSecrets(mlkemSecret, x25519Secret, x25519Ciphertext, k.x25519Key.Bytes())
	ciphertext := slices.Concat(mlkemCiphertext, x25519Ciphertext)

	return secret, ciphertext, nil
}

// Decapsulate recovers the shared secret associated with ciphertext.
// It returns an error if the X25519 shared secret is all zero, even for
// a ciphertext of the correct length.
//
// ML-KEM uses implicit rejection. Modifying the ML-KEM component can
// produce a different shared secret without an error.
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if !k.isValid() {
		return nil, errPrivateKey
	}

	if len(ciphertext) != CiphertextSize {
		return nil, errCiphertext
	}

	mlkemCiphertext := ciphertext[:mlkem.CiphertextSize768]
	x25519Ciphertext := ciphertext[mlkem.CiphertextSize768:]

	return k.decapsulate(mlkemCiphertext, x25519Ciphertext)
}

// isValid reports whether k was created by this package and not left as
// a nil pointer or zero value.
func (k *PrivateKey) isValid() bool {
	return k != nil && k.public.isValid()
}

// decapsulate recovers both component secrets and combines them.
func (k *PrivateKey) decapsulate(mlkemCiphertext, x25519Ciphertext []byte) ([]byte, error) {
	// The X25519 ciphertext is the sender's ephemeral public key.
	ephemeral, err := ecdh.X25519().NewPublicKey(x25519Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ephemeral key: %w", err)
	}

	x25519Secret, err := k.x25519Key.ECDH(ephemeral)
	if err != nil {
		return nil, fmt.Errorf("xwing: decapsulate X25519: %w", err)
	}

	mlkemSecret, err := k.mlkemKey.Decapsulate(mlkemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("xwing: decapsulate ML-KEM: %w", err)
	}

	return combineSecrets(mlkemSecret, x25519Secret, x25519Ciphertext, k.public.x25519Key.Bytes()), nil
}

// combineSecrets implements the X-Wing combiner:
//
//	SHA3-256(mlkemSecret || x25519Secret || x25519Ciphertext || x25519Public || label)
func combineSecrets(mlkemSecret, x25519Secret, x25519Ciphertext, x25519Public []byte) []byte {
	input := make([]byte, 0, combinerInputSize)
	input = append(input, mlkemSecret...)
	input = append(input, x25519Secret...)
	input = append(input, x25519Ciphertext...)
	input = append(input, x25519Public...)
	input = append(input, xwingLabel...)
	secret := sha3.Sum256(input)

	return secret[:]
}
