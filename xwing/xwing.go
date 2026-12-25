// Package xwing implements the X-Wing KEM from draft-connolly-cfrg-xwing-kem-11.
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
	x25519Size = 32
	label      = "\\.//^\\"
)

var (
	errPrivateKey = errors.New("xwing: invalid private key")
	errPublicKey  = errors.New("xwing: invalid public key")
	errCiphertext = errors.New("xwing: invalid ciphertext length")
)

// PublicKey is an immutable X-Wing encapsulation key.
type PublicKey struct {
	pq *mlkem.EncapsulationKey768
	x  *ecdh.PublicKey
}

// PrivateKey is an immutable X-Wing decapsulation key.
type PrivateKey struct {
	seed   [PrivateKeySize]byte
	pq     *mlkem.DecapsulationKey768
	x      *ecdh.PrivateKey
	public PublicKey
}

// GenerateKey creates a private key using the system CSPRNG.
func GenerateKey() (*PrivateKey, error) {
	return generateKey(rand.Reader)
}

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

	expanded := sha3.SumSHAKE256(seed, mlkem.SeedSize+x25519Size)

	return privateKeyFromComponents(seed, expanded[:mlkem.SeedSize], expanded[mlkem.SeedSize:])
}

func privateKeyFromComponents(seed, pqSeed, xSeed []byte) (*PrivateKey, error) {
	mlkemKey, err := mlkem.NewDecapsulationKey768(pqSeed)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ML-KEM private key: %w", err)
	}

	x25519Key, err := ecdh.X25519().NewPrivateKey(xSeed)
	if err != nil {
		return nil, fmt.Errorf("xwing: import X25519 private key: %w", err)
	}

	return &PrivateKey{
		seed:   [PrivateKeySize]byte(seed),
		pq:     mlkemKey,
		x:      x25519Key,
		public: PublicKey{pq: mlkemKey.EncapsulationKey(), x: x25519Key.PublicKey()},
	}, nil
}

// NewPublicKey parses and validates an encoded X-Wing public key.
func NewPublicKey(encoded []byte) (*PublicKey, error) {
	if len(encoded) != PublicKeySize {
		return nil, errPublicKey
	}

	return publicKeyFromComponents(encoded[:mlkem.EncapsulationKeySize768], encoded[mlkem.EncapsulationKeySize768:])
}

func publicKeyFromComponents(pqEncoded, xEncoded []byte) (*PublicKey, error) {
	mlkemKey, err := mlkem.NewEncapsulationKey768(pqEncoded)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ML-KEM public key: %w", err)
	}

	x25519Key, err := ecdh.X25519().NewPublicKey(xEncoded)
	if err != nil {
		return nil, fmt.Errorf("xwing: import X25519 public key: %w", err)
	}

	return &PublicKey{pq: mlkemKey, x: x25519Key}, nil
}

// PublicKey returns a copy of the corresponding public key, or nil for an invalid receiver.
func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil || k.public.x == nil {
		return nil
	}

	public := k.public

	return &public
}

// Bytes returns a copy of the secret seed, or nil for an invalid receiver.
func (k *PrivateKey) Bytes() []byte {
	if k == nil || k.public.x == nil {
		return nil
	}

	return bytes.Clone(k.seed[:])
}

// Bytes returns an encoded copy of the public key, or nil for an invalid receiver.
func (k *PublicKey) Bytes() []byte {
	if k == nil || k.x == nil {
		return nil
	}

	return slices.Concat(k.pq.Bytes(), k.x.Bytes())
}

// Encapsulate uses the system CSPRNG and returns the shared secret first,
// followed by its ciphertext.
func (k *PublicKey) Encapsulate() ([]byte, []byte, error) {
	if k == nil || k.x == nil {
		return nil, nil, errPublicKey
	}

	return k.encapsulate(ecdh.X25519().GenerateKey(rand.Reader))
}

func (k *PublicKey) encapsulate(ephemeral *ecdh.PrivateKey, err error) ([]byte, []byte, error) {
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: generate ephemeral key: %w", err)
	}

	secretPQ, cipherPQ := k.pq.Encapsulate()

	return k.finishEncapsulation(ephemeral, secretPQ, cipherPQ)
}

func (k *PublicKey) finishEncapsulation(ephemeral *ecdh.PrivateKey, secretPQ, cipherPQ []byte) ([]byte, []byte, error) {
	secretX, err := ephemeral.ECDH(k.x)
	if err != nil {
		return nil, nil, fmt.Errorf("xwing: encapsulate X25519: %w", err)
	}

	cipherX := ephemeral.PublicKey().Bytes()

	return combine(secretPQ, secretX, cipherX, k.x.Bytes()), slices.Concat(cipherPQ, cipherX), nil
}

// Decapsulate recovers the shared secret associated with ciphertext.
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if k == nil || k.public.x == nil {
		return nil, errPrivateKey
	}

	if len(ciphertext) != CiphertextSize {
		return nil, errCiphertext
	}

	return k.decapsulate(ciphertext[:mlkem.CiphertextSize768], ciphertext[mlkem.CiphertextSize768:])
}

func (k *PrivateKey) decapsulate(cipherPQ, cipherX []byte) ([]byte, error) {
	ephemeral, err := ecdh.X25519().NewPublicKey(cipherX)
	if err != nil {
		return nil, fmt.Errorf("xwing: import ephemeral key: %w", err)
	}

	secretX, err := k.x.ECDH(ephemeral)
	if err != nil {
		return nil, fmt.Errorf("xwing: decapsulate X25519: %w", err)
	}

	secretPQ, err := k.pq.Decapsulate(cipherPQ)
	if err != nil {
		return nil, fmt.Errorf("xwing: decapsulate ML-KEM: %w", err)
	}

	return combine(secretPQ, secretX, cipherX, k.public.x.Bytes()), nil
}

func combine(secretPQ, secretX, cipherX, publicX []byte) []byte {
	input := make([]byte, 0, 2*SharedSecretSize+2*x25519Size+len(label))
	input = append(input, secretPQ...)
	input = append(input, secretX...)
	input = append(input, cipherX...)
	input = append(input, publicX...)
	input = append(input, label...)
	secret := sha3.Sum256(input)

	return secret[:]
}
