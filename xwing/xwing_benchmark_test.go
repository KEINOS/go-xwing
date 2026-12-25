package xwing_test

import (
	"testing"

	"github.com/KEINOS/go-xwing/xwing"
)

func BenchmarkXWing(b *testing.B) {
	key, public, ciphertext := benchmarkKeys(b)
	encoded := public.Bytes()

	b.Run("GenerateKey", func(b *testing.B) {
		for b.Loop() {
			_, err := xwing.GenerateKey()
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("PublicKeyBytes", func(b *testing.B) {
		for b.Loop() {
			_ = public.Bytes()
		}
	})

	b.Run("NewPublicKey", func(b *testing.B) {
		for b.Loop() {
			_, err := xwing.NewPublicKey(encoded)
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Encapsulate", func(b *testing.B) {
		for b.Loop() {
			_, _, err := public.Encapsulate()
			if err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Decapsulate", func(b *testing.B) {
		for b.Loop() {
			_, err := key.Decapsulate(ciphertext)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func benchmarkKeys(b *testing.B) (*xwing.PrivateKey, *xwing.PublicKey, []byte) {
	b.Helper()

	key, err := xwing.GenerateKey()
	if err != nil {
		b.Fatal(err)
	}

	public := key.PublicKey()

	_, ciphertext, err := public.Encapsulate()
	if err != nil {
		b.Fatal(err)
	}

	return key, public, ciphertext
}
