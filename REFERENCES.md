# X-Wing 仕様と実装のまとめ

- 作成日: 2026-12-23
- 対象: [draft-connolly-cfrg-xwing-kem-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt)（2026-09-23 付、2027-03-27 失効）
- 位置づけ: 個人提出の Internet-Draft（Informational）。**RFC ではない**

「§」は上記 draft の節番号。「実測」は Go 1.27.5 などで実際に動かした結果を示す。

## 1. 概要

X-Wing は、X25519 と ML-KEM-768 を 1 つにまとめたハイブリッド KEM。SHA3 が安全で、かつ X25519 と ML-KEM-768 の**少なくとも一方**が安全なら、機密性が保たれる（§6）。

| 性質 | X-Wing |
| --- | --- |
| 機密性（IND-CCA） | あり |
| 送信者の認証 | **なし**。HPKE の AuthEncap / AuthDecap も非対応（§5.6） |
| 非対話の鍵共有（NIKE） | **不可**。`ct` の送信が必要 |
| 受信者の長期鍵が漏れた場合の前方秘匿性 | **なし** |

## 2. 仕様

### 2.1 サイズ（§5.1）

すべて固定長。

| 項目 | バイト数 | 内訳 |
| --- | ---: | --- |
| 秘密鍵 `sk` | 32 | 乱数シード |
| 公開鍵 `pk` | 1,216 | `pk_M` 1,184 ‖ `pk_X` 32 |
| 暗号文 `ct` | 1,120 | `ct_M` 1,088 ‖ `ct_X` 32 |
| 共有鍵 `ss` | 32 | |

添字 M は ML-KEM-768、X は X25519。連結順は、どれも ML-KEM が先。

**`ct` に方式 ID などのヘッダーはない。** 付ける場合は、X-Wing の外側にあるアプリ独自の形式になる。

### 2.2 鍵生成（§5.2）

```text
sk       = random(32)
expanded = SHAKE256(sk, 96 バイト)
(pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
sk_X     = expanded[64:96]
pk_X     = X25519(sk_X, 基点)
pk       = pk_M ‖ pk_X
```

### 2.3 Combiner

```text
ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)
```

`XWingLabel` は 6 バイト固定: `5c 2e 2f 2f 5e 5c`（ASCII で `\.//^\`）

- ラベルは**末尾**に置く。
- `ct_M` と `pk_M` は入れない。ML-KEM-768 の性質に依存した省略なので、**他の KEM に差し替えて流用してはならない**（§6）。

### 2.4 カプセル化（§5.4）

```text
ek_X = random(32)
ct_X = X25519(ek_X, 基点)
ss_X = X25519(ek_X, pk_X)
(ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)
ss   = Combiner(ss_M, ss_X, ct_X, pk_X)
ct   = ct_M ‖ ct_X
```

### 2.5 カプセル化の解除（§5.5）

```text
ct_M = ct[0:1088],  ct_X = ct[1088:1120]
ss_M = ML-KEM-768.Decap(ct_M, sk_M)
ss_X = X25519(sk_X, ct_X)
ss   = Combiner(ss_M, ss_X, ct_X, pk_X)
```

`ct` が改ざんされても、通常は Decap 自体はエラーにならず、送信側と異なる `ss` が得られる。

- **`ct_M` の改ざん**: ML-KEM-768 の内部検証に失敗し、暗黙的拒否により代替の `ss_M` が得られる。
- **`ct_X` の改ざん**: `ct_X` 自体が Combiner の入力なので、`ss` が変わる。

HPKE では、その値から導出した鍵での AEAD 認証が失敗し、改ざんとして検知できる。Go の実装は、`ct` の長さが異なる場合と X25519 の共有値が全ゼロになる場合に限り、Decap の段階でエラーを返す（いずれも実測）。

### 2.6 要求事項

| 節 | 内容 | 強さ |
| --- | --- | --- |
| §3 | 乱数は暗号学的に安全な生成器から得る | 必須 |
| §4 | Encaps 時に ML-KEM 公開鍵を検査し（FIPS 203 §7.2）、失敗ならエラーにする | 必須 |
| §4 | Decap 時の ML-KEM 秘密鍵の検査（FIPS 203 §7.3） | 不要 |
| §5.2.1 | 乱数を外から渡す鍵生成（`sk` 32 バイト） | 任意 |
| §5.4.1 | 乱数を外から渡す Encaps（`eseed` 64 バイト） | 任意 |
| §5.5.1 | 展開後の秘密鍵をキャッシュする | 任意 |
| §5.5.1 | 展開後の秘密鍵を**実装間で受け渡さない** | MUST NOT |
| §5.7 | TLS で公開鍵の検査に失敗したら、サーバーは `illegal_parameter` で中断する | MUST |
| §5.8.1 | X.509: 公開鍵を直接格納し、`id-XWing` を使い、parameters は省略する | MUST |
| §5.8.2 | PKCS#8: 32 バイトの `sk` を格納し、`id-XWing` を使い、publicKey は含めない | MUST |

### 2.7 仕様に明記がなく、実装で差が出うる点

- **入力長が異なる場合の扱い**: 本文 §5.1 は鍵と暗号文の固定長を定めているが、長さが違うときの処理は規定していない。付録 B の参照実装は入力長を明示的に検査する。実装でも必ず検査する。
- **X25519 の結果が全ゼロになる場合**: 扱いの規定がない。Go はエラーにする（実測）。

### 2.8 識別子

| 用途 | 値 |
| --- | --- |
| HPKE KEM ID | `0x647a`（25722、IANA に登録済み。登録簿の参照先は draft-06） |
| TLS named group の割り当て要求値（§7） | `0x647a`（25722、IANA では未割り当て） |
| OID `id-XWing` | `1.3.6.1.4.1.62253.25722` |

TLS 1.3 の `X25519MLKEM768` は別の方式で、登録値は `0x11ec`（4588）。両者に互換性はない。 [IANA HPKE KEM Identifiers](https://www.iana.org/assignments/hpke/hpke.xhtml#hpke-kem-ids) · [IANA TLS Supported Groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)

## 3. HPKE で使う場合

HPKE（RFC 9180）の KEM として使うと、鍵導出、nonce の管理、AEAD まで HPKE が扱う。

このサンプルで使う Go の `hpke.Seal` は、次の形式で返す。アプリケーションのプロトコルでは、`enc` と AEAD 暗号文を別々のフィールドに格納することもできる。 [Go `hpke.Seal`](https://pkg.go.dev/crypto/hpke@go1.27.5#Seal) · [RFC 9180 §10](https://www.rfc-editor.org/rfc/rfc9180.html#section-10)

```text
[ enc = X-Wing の ct 1,120 バイト | AEAD 暗号文 ]
```

- KEM・KDF・AEAD・`info` を送受信で揃える。
- HPKE の `Export` で得た鍵は、X-Wing の `ss` そのものではない。

### `DeriveKeyPair` の非互換に注意

任意の鍵素材（ikm）から鍵ペアを作る `DeriveKeyPair` は、仕様によって計算が異なる。

| 仕様・実装 | 32 バイトのシードの求め方 |
| --- | --- |
| X-Wing draft-11 §5.6 | `SHAKE256(ikm)` |
| Go `crypto/hpke`（draft-ietf-hpke-pq に準拠） | HPKE のラベル付き SHAKE256 |

同じ ikm から**異なる鍵ペア**ができる（実測）。実装間で鍵を共有するときは、ikm ではなく **32 バイトの `sk`** を渡す。

## 4. 実装一覧

### 4.1 動作を確認した実装

標準ライブラリの `crypto/hpke` は Go 1.26 で導入された。このリポジトリでの最低バージョンは `go.mod` の Go 1.26.0。 [Go 1.26 リリースノート](https://go.dev/doc/go1.26)

Go 1.26.0（darwin/arm64）で `go run .` を実行し、単発・分割・連続メッセージの復号、AEAD 暗号文の改ざん検知、HPKE Export で導出した鍵の一致を確認した。`go test ./...` はテストファイルなしで正常終了した。

| 言語 | 実装 | 層 | 確認内容 |
| --- | --- | --- | --- |
| Go | 標準 `crypto/hpke`（1.27.5 で確認） | HPKE | 出力を、仕様から独立に書いた実装で復号 |
| Python | [`cryptography`](https://pypi.org/project/cryptography/) 51.0.1 | HPKE | Go と双方向に復号 |
| JavaScript | [`@hpke/hybridkem-x-wing`](https://www.npmjs.com/package/@hpke/hybridkem-x-wing) 0.7.1 | HPKE | Go と双方向に復号 |
| JavaScript | [`@noble/post-quantum`](https://www.npmjs.com/package/@noble/post-quantum) 0.8.1（`ml_kem768_x25519`） | KEM | draft-11 のベクトル 1 と一致 |
| Rust | [RustCrypto `x-wing`](https://github.com/RustCrypto/KEMs/tree/master/x-wing) 0.1.1（draft-06 と表記） | KEM | 付属ベクトルに合格。Go の `ct` から noble と同じ `ss` を導出 |

いずれも `ct` は 1,120 バイトで、ヘッダーはない。

### 4.2 資料のみで確認した実装（未実行）

| 言語 | 実装 | 層 | 備考 |
| --- | --- | --- | --- |
| C | [libsodium](https://github.com/jedisct1/libsodium-doc/blob/master/public-key_cryptography/key_encapsulation.md) 1.0.22 以降 | KEM | `crypto_kem_*` が X-Wing |
| C / C++ | [BoringSSL](https://github.com/google/boringssl/blob/main/include/openssl/xwing.h) | KEM / HPKE | API の安定性は保証されない |
| Swift | [Apple CryptoKit](https://developer.apple.com/documentation/cryptokit/xwingmlkem768x25519) | KEM / HPKE | `XWingMLKEM768X25519` |
| Java | [Bouncy Castle](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/) | KEM / HPKE | HPKE は 1.86 以降。1.87 の資料に JCA 名 `X-WING` |
| PHP | [sodium 拡張](https://github.com/php/php-src/pull/23420) 8.6 以降 | KEM | libsodium 1.0.22 以降が必要 |
| Go | [CIRCL](https://github.com/cloudflare/circl/pull/471)、[FiloSottile/mlkem768](https://github.com/FiloSottile/mlkem768) | KEM | draft の付録 A に掲載 |
| Rust | [Orion](https://github.com/orion-rs/orion) | KEM | draft の付録 A に掲載 |

### 4.3 実験的・小規模な実装（未実行）

| 言語 | 実装 | 備考 |
| --- | --- | --- |
| Python | draft 付録 B の `xwing.py` | 参照実装。実行時間から秘密鍵が漏れるため**本番使用不可** |
| Python | [`xwing-kem`](https://github.com/systemslibrarian/xwing-kem) | PyPI で配布 |
| C11 | [`c-xwing`](https://github.com/gcpino/c-xwing) | 依存なし、動的メモリ確保なし |
| Kotlin | [`PilouGit/xwing`](https://github.com/PilouGit/xwing) | Java 21 以降の標準 KEM API に対応 |
| Dart | [`biometric_signature`](https://github.com/chamodanethra/biometric_signature/pull/89) のサンプル | 例とテスト用。定数時間ではない |
| Jasmin | [Jazzline 論文](https://mquaresma.github.io/assets/jazzline.pdf)の実装 | 論文によれば、形式検証された初の X-Wing 実装 |
| Rust | [`xwing-kem.rs`](https://github.com/rugo/xwing-kem.rs) | 古い -00 版。**使用を避ける** |

## 5. 相互運用のチェックリスト

- [ ] `pk` が 1,216、`ct` が 1,120、`ss` と `sk` が 32 バイトである
- [ ] `ct` の先頭に独自ヘッダーを付けていない（付ける場合は、相手と形式を合意している）
- [ ] `ct_M` が先、`ct_X` が後になっている
- [ ] 秘密鍵は 32 バイトの `sk` で受け渡し、ikm や展開後の鍵を渡していない
- [ ] 相手が KEM だけの実装か、HPKE まで含む実装かを確認した
- [ ] HPKE の場合、KDF・AEAD・`info` が一致している
- [ ] `enc` と暗号文を別々に扱う実装（hpke-js、CryptoKit など）とは、1,120 バイト目で分割・連結している
- [ ] テストベクトルで照合した

Python の `cryptography` は 32 バイトの `sk` を直接受け取らないため、展開して渡す。

```python
e = hashlib.shake_256(sk).digest(96)
key = hpke.MLKEM768X25519PrivateKey(
    mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64]),
    x25519.X25519PrivateKey.from_private_bytes(e[64:]))
```

## 6. テストベクトル

draft 付録 C の 3 件。入力は `SHAKE128("")` の出力を先頭から 96 バイトずつ使い、`sk` 32 バイトと `eseed` 64 バイトに分けると再現できる（実測で 3 件とも一致）。draft では、ベクトルは今後差し替え予定（TODO）とされている。

| # | `ss` |
| :--: | :-- |
| 1 | `d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384` |
| 2 | `f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150` |
| 3 | `953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f` |

## 7. 参考資料

- [X-Wing draft-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt)
- [X-Wing の安全性証明（ePrint 2024/039）](https://eprint.iacr.org/2024/039)
- [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
- [RFC 7748: X25519](https://www.rfc-editor.org/rfc/rfc7748)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
