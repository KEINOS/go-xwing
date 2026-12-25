package xwing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

type vector struct {
	Seed  string `json:"seed"`
	PK    string `json:"pk"`
	Eseed string `json:"eseed"`
	CT    string `json:"ct"`
	SS    string `json:"ss"`
}

func TestGenerateKeyReaderFailure(t *testing.T) {
	t.Parallel()

	for _, size := range []int{0, PrivateKeySize - 1} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			t.Parallel()

			reader := io.MultiReader(bytes.NewReader(make([]byte, size)), iotest.ErrReader(io.ErrClosedPipe))

			key, err := generateKey(reader)
			if key != nil || !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("after %d bytes, expected nil key and wrapped reader error, got %v", size, err)
			}
		})
	}
}

func TestDraft11Decapsulation(t *testing.T) {
	t.Parallel()

	for index, entry := range loadVectors(t) {
		t.Run(strconv.Itoa(index+1), func(t *testing.T) {
			t.Parallel()

			seed := decodeHex(t, entry.Seed)
			key, err := NewPrivateKey(seed)
			mustSucceed(t, err)
			requireBytes(t, "private key", key.Bytes(), seed)
			requireBytes(t, "public key", key.PublicKey().Bytes(), decodeHex(t, entry.PK))

			secret, err := key.Decapsulate(decodeHex(t, entry.CT))
			mustSucceed(t, err)
			requireBytes(t, "shared secret", secret, decodeHex(t, entry.SS))
		})
	}
}

func TestDraft11Encapsulation(t *testing.T) {
	t.Parallel()

	for index, entry := range loadVectors(t) {
		t.Run(strconv.Itoa(index+1), func(t *testing.T) {
			t.Parallel()

			publicBytes := decodeHex(t, entry.PK)
			key, err := NewPublicKey(publicBytes)
			mustSucceed(t, err)
			requireBytes(t, "public key", key.Bytes(), publicBytes)

			randomness := decodeHex(t, entry.Eseed)
			ephemeral, err := ecdh.X25519().NewPrivateKey(randomness[SharedSecretSize:])
			mustSucceed(t, err)

			mlkemSecret, mlkemCiphertext, err := mlkemtest.Encapsulate768(key.mlkemKey, randomness[:SharedSecretSize])
			mustSucceed(t, err)

			secret, ciphertext, err := key.finishEncapsulation(ephemeral, mlkemSecret, mlkemCiphertext)
			mustSucceed(t, err)
			requireBytes(t, "ciphertext", ciphertext, decodeHex(t, entry.CT))
			requireBytes(t, "shared secret", secret, decodeHex(t, entry.SS))
		})
	}
}

func TestRoundTripAndImplicitRejection(t *testing.T) {
	t.Parallel()

	key, err := GenerateKey()
	mustSucceed(t, err)

	secret, ciphertext, err := key.PublicKey().Encapsulate()
	mustSucceed(t, err)

	recovered, err := key.Decapsulate(ciphertext)
	mustSucceed(t, err)
	requireBytes(t, "shared secret", recovered, secret)

	ciphertext[0] ^= 1

	recovered, err = key.Decapsulate(ciphertext)
	mustSucceed(t, err)

	if bytes.Equal(recovered, secret) {
		t.Fatal("changed ML-KEM ciphertext returned the original secret")
	}
}

func TestConcurrentKeyReuse(t *testing.T) {
	t.Parallel()

	key, err := GenerateKey()
	mustSucceed(t, err)

	public := key.PublicKey()
	start := make(chan struct{})

	const workers = 8

	var group sync.WaitGroup

	var results [workers]struct {
		secret, recovered []byte
		err               error
	}

	for index := range results {
		group.Go(func() {
			<-start

			result := &results[index]

			secret, ciphertext, err := public.Encapsulate()
			if err != nil {
				result.err = err

				return
			}

			result.secret = secret
			result.recovered, result.err = key.Decapsulate(ciphertext)
		})
	}

	close(start)
	group.Wait()

	for _, result := range results {
		mustSucceed(t, result.err)
		requireBytes(t, "shared secret", result.recovered, result.secret)
	}
}

func TestInvalidInputs(t *testing.T) {
	t.Parallel()

	key, err := GenerateKey()
	mustSucceed(t, err)

	_, err = NewPrivateKey(append(key.Bytes(), 0))
	requireError(t, err)

	_, err = NewPublicKey(append(key.PublicKey().Bytes(), 0))
	requireError(t, err)

	for _, size := range []int{0, CiphertextSize - 1, CiphertextSize + 1} {
		secret, err := key.Decapsulate(make([]byte, size))
		if secret != nil || !errors.Is(err, errCiphertext) {
			t.Fatalf("ciphertext length %d: expected a length error and nil secret, got %v", size, err)
		}
	}

	encoded := key.PublicKey().Bytes()
	clear(encoded[mlkem.EncapsulationKeySize768:])

	lowOrder, err := NewPublicKey(encoded)
	mustSucceed(t, err)

	_, _, err = lowOrder.Encapsulate()
	requireError(t, err)

	_, err = key.Decapsulate(make([]byte, CiphertextSize))
	requireError(t, err)

	encoded[0], encoded[1] = 0xff, 0xff

	_, err = NewPublicKey(encoded)
	requireError(t, err)
}

func TestUninitializedPrivateKeys(t *testing.T) {
	t.Parallel()

	var zero PrivateKey
	for _, key := range []*PrivateKey{nil, &zero} {
		if key.Bytes() != nil || key.PublicKey() != nil {
			t.Fatal("uninitialized private key returned key material")
		}

		secret, err := key.Decapsulate(make([]byte, CiphertextSize))
		if secret != nil || !errors.Is(err, errPrivateKey) {
			t.Fatalf("expected a private-key error and nil secret, got %v", err)
		}
	}
}

func TestUninitializedPublicKeys(t *testing.T) {
	t.Parallel()

	var zero PublicKey
	for _, key := range []*PublicKey{nil, &zero} {
		if key.Bytes() != nil {
			t.Fatal("uninitialized public key returned key material")
		}

		secret, ciphertext, err := key.Encapsulate()
		if secret != nil || ciphertext != nil || !errors.Is(err, errPublicKey) {
			t.Fatalf("expected a public-key error and nil outputs, got %v", err)
		}
	}
}

func loadVectors(t *testing.T) []vector {
	t.Helper()

	data, err := os.ReadFile("testdata/draft-11.json")
	mustSucceed(t, err)

	var vectors []vector

	mustSucceed(t, json.Unmarshal(data, &vectors))

	const appendixVectorCount = 3
	if len(vectors) != appendixVectorCount {
		t.Fatalf("got %d Appendix C vectors, want %d", len(vectors), appendixVectorCount)
	}

	return vectors
}

func decodeHex(t *testing.T, encoded string) []byte {
	t.Helper()

	decoded, err := hex.DecodeString(encoded)
	mustSucceed(t, err)

	return decoded
}

func mustSucceed(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

func requireError(t *testing.T, err error) {
	t.Helper()

	if err == nil {
		t.Fatal("expected an error")
	}
}

func requireBytes(t *testing.T, label string, got, want []byte) {
	t.Helper()

	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch", label)
	}
}

func TestPublicKeyAssignmentDoesNotChangePrivateKey(t *testing.T) {
	t.Parallel()

	other, err := GenerateKey()
	mustSucceed(t, err)

	var zero PublicKey

	for name, replacement := range map[string]PublicKey{"different": *other.PublicKey(), "zero": zero} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key, err := GenerateKey()
			mustSucceed(t, err)

			public := key.PublicKey()
			original := public.Bytes()
			secret, ciphertext, err := public.Encapsulate()
			mustSucceed(t, err)

			*public = replacement

			requireBytes(t, "public key", key.PublicKey().Bytes(), original)

			recovered, err := key.Decapsulate(ciphertext)
			mustSucceed(t, err)
			requireBytes(t, "shared secret", recovered, secret)
		})
	}
}

func TestComponentFailures(t *testing.T) {
	t.Parallel()

	seed := make([]byte, PrivateKeySize)
	for _, testCase := range []struct {
		mlkemSeed, x25519Seed []byte
		message               string
	}{
		{nil, make([]byte, x25519Size), "import ML-KEM private key"},
		{make([]byte, mlkem.SeedSize), nil, "import X25519 private key"},
	} {
		got, err := privateKeyFromComponents(seed, testCase.mlkemSeed, testCase.x25519Seed)
		if got != nil || err == nil || !strings.Contains(err.Error(), testCase.message) {
			t.Fatalf("private component: %v", err)
		}
	}
}

func TestPublicComponentFailure(t *testing.T) {
	t.Parallel()

	key, err := NewPrivateKey(make([]byte, PrivateKeySize))
	mustSucceed(t, err)

	got, err := publicKeyFromComponents(key.public.mlkemKey.Bytes(), nil)
	if got != nil || err == nil || !strings.Contains(err.Error(), "import X25519 public key") {
		t.Fatalf("public component: %v", err)
	}
}

func TestEphemeralKeyErrorPropagation(t *testing.T) {
	t.Parallel()

	key, err := NewPrivateKey(make([]byte, PrivateKeySize))
	mustSucceed(t, err)

	secret, ciphertext, err := key.PublicKey().encapsulate(nil, io.ErrClosedPipe)
	if secret != nil || ciphertext != nil || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("ephemeral key error: %v", err)
	}
}

func TestDecapsulationComponentFailures(t *testing.T) {
	t.Parallel()

	key, err := NewPrivateKey(make([]byte, PrivateKeySize))
	mustSucceed(t, err)

	secret, err := key.decapsulate(nil, nil)
	if secret != nil || err == nil || !strings.Contains(err.Error(), "import ephemeral key") {
		t.Fatalf("ephemeral: %v", err)
	}

	secret, err = key.decapsulate(nil, key.public.x25519Key.Bytes())
	if secret != nil || err == nil || !strings.Contains(err.Error(), "decapsulate ML-KEM") {
		t.Fatalf("ciphertext: %v", err)
	}
}
