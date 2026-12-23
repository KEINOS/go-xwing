// HPKE (RFC 9180, Base モード) + X-Wing (X25519 + ML-KEM-768) の最小例。
// Go 1.26.0 以降、標準ライブラリのみ。
//
// 出力は独自ヘッダーのない [ct (enc) 1,120 バイト | AEAD 暗号文]。
// 他の HPKE 実装と接続するときは、KEM・KDF・AEAD・info を相手と揃える。
//
//nolint:forbidigo,gochecknoglobals // allow fmt due to main
package main

import (
	"bytes"
	"crypto/hpke"
	"fmt"
	"log"
)

// encSize は X-Wing の ct (HPKE では enc) のバイト数。ML-KEM-768 1,088 + X25519 32。
const encSize = 1120

// replyKeySize は HPKE Export で導出する応答用の鍵のバイト数。
const replyKeySize = 32

// 用途ラベル。送受信で一致しないと復号に失敗する。
var info = []byte("example.com/myapp message v1")

// exitOnErr logs and exits with 1 if err is not nil. It is a function variable to
// ease mock during tests.
var exitOnErr = func(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

var (
	kem  = hpke.MLKEM768X25519() // X-Wing (KEM ID 0x647a)
	kdf  = hpke.HKDFSHA256()     // 0x0001
	aead = hpke.AES256GCM()      // 0x0002
)

func main() {
	// --- Bob: 鍵生成。公開鍵だけを配布する ---
	sk, err := kem.GenerateKey()
	exitOnErr(err)

	pkBytes := sk.PublicKey().Bytes()
	skBytes, err := sk.Bytes() // 32 バイトのシード。秘密情報として保管する
	exitOnErr(err)
	fmt.Printf("KEM ID=%#x 公開鍵=%d 秘密鍵=%d バイト\n", kem.ID(), len(pkBytes), len(skBytes))

	// --- 1. 単発メッセージ: 送信 1 回で完了 ---
	plaintext := []byte("こんにちは、Bob")
	msg, err := encrypt(pkBytes, plaintext)
	exitOnErr(err)

	bobKey, err := kem.NewPrivateKey(skBytes) // 保管した秘密鍵を復元
	exitOnErr(err)
	got, err := decrypt(bobKey, msg)
	exitOnErr(err)
	fmt.Printf("単発: %s (本文 %d → 送信 %d バイト)\n", got, len(plaintext), len(msg))

	// ct と暗号文を別々に扱う実装 (hpke-js、CryptoKit など) とは、この位置で分割・連結する
	enc, body := msg[:encSize], msg[encSize:]
	split, err := hpke.NewRecipient(enc, bobKey, kdf, aead, info)
	exitOnErr(err)
	got, err = split.Open(nil, body)
	exitOnErr(err)
	fmt.Printf("分割: %s (ct %d + 暗号文 %d バイト)\n", got, len(enc), len(body))

	// AEAD 暗号文の改ざん検知テスト（末尾の 1 ビットを反転）
	msg[len(msg)-1] ^= 1

	_, err = decrypt(bobKey, msg)
	if err != nil {
		fmt.Println("AEAD 暗号文の改ざんテスト: OK（復号を拒否）:", err)
	} else {
		log.Fatal("AEAD 暗号文の改ざんテスト: NG（改ざんされたデータを復号してしまった）")
	}

	// --- 2. 連続メッセージ: ct (enc) を送るのは最初の 1 回だけ ---
	enc, sender, err := hpke.NewSender(sk.PublicKey(), kdf, aead, info)
	exitOnErr(err)
	recipient, err := hpke.NewRecipient(enc, bobKey, kdf, aead, info)
	exitOnErr(err)

	for _, message := range []string{"1 通目", "2 通目"} {
		aad := []byte("header") // 暗号化しないが改ざんを検知したいデータ
		c, err := sender.Seal(aad, []byte(message))
		exitOnErr(err)
		p, err := recipient.Open(aad, c) // Seal と同じ順番で呼ぶ
		exitOnErr(err)
		fmt.Printf("連続: %s (追加 %d バイト)\n", p, len(c)-len(message))
	}

	// --- 3. HPKE Export で応答用の鍵を導出する ---
	k1, err := sender.Export("reply key v1", replyKeySize)
	exitOnErr(err)
	k2, err := recipient.Export("reply key v1", replyKeySize)
	exitOnErr(err)
	fmt.Println("HPKE Export で導出した鍵が一致:", bytes.Equal(k1, k2))
}

// encrypt は [ct 1,120 バイト | AEAD 暗号文] を返す。
func encrypt(pkBytes, plaintext []byte) ([]byte, error) {
	pk, err := kem.NewPublicKey(pkBytes)
	if err != nil {
		return nil, wrapError(err, "failed to generate new public key")
	}

	encrypted, err := hpke.Seal(pk, kdf, aead, info, plaintext)

	return encrypted, wrapError(err, "failed to encrypt plaintext")
}

func decrypt(sk hpke.PrivateKey, msg []byte) ([]byte, error) {
	data, err := hpke.Open(sk, kdf, aead, info, msg)

	return data, wrapError(err, "failed to decrypt ciphertext")
}

func wrapError(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}

	message := format
	if len(args) > 0 {
		message = fmt.Sprintf(format, args...)
	}

	return fmt.Errorf(message+":%w", err) //nolint:err113 // allow dynamic error here
}
