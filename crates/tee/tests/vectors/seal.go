// Seals two account seeds the way crates/tee/src/seal.rs does, with Go's crypto/hpke, and prints seal.json. Public test
// values only. Needs Go 1.26: go run seal.go > seal.json
package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	kem := hpke.MLKEM768X25519()
	key := must(kem.NewPrivateKey(bytes.Repeat([]byte{0x42}, 32)))
	pub := key.PublicKey().Bytes()
	id := sha256.Sum256(append([]byte("pqkeygen-tee machine key v1"), pub...))
	header := fmt.Sprintf(`{"machine":"%x","job":{"chain_id":560048,"b":16,"passes":2,"time":1798300000,"indices":[7,8]}}`, id)
	enc, s, err := hpke.NewSender(key.PublicKey(), hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("pqkeygen-tee seeds v1"))
	if err != nil {
		panic(err)
	}
	var plain []byte
	for _, b := range []byte{0x11, 0x22, 0x33} {
		plain = append(plain, bytes.Repeat([]byte{b}, 32)...)
	}
	ct := must(s.Seal([]byte(header), plain))
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	e.Encode(map[string]any{
		"private_key": hex.EncodeToString(must(key.Bytes())),
		"public_key":  hex.EncodeToString(pub),
		"sealed": map[string]any{
			"pqkeygen_tee_sealed": 1,
			"header":              header,
			"encapsulated":        hex.EncodeToString(enc),
			"ciphertext":          hex.EncodeToString(ct),
		},
	})
}
