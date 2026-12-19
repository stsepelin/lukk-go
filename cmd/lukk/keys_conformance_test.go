//go:build conformance

package main

import (
	"crypto"
	"crypto/rand"
	"encoding/pem"
	"os/exec"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestPHPEncryptedSigningKey(t *testing.T) {
	const export = `
		$options = $argv[1] === "RS256"
			? ["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 2048]
			: ["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"];
		$key = openssl_pkey_new($options);
		if (!$key || !openssl_pkey_export($key, $pem, stream_get_contents(STDIN))) exit(1);
		echo $pem, openssl_pkey_get_details($key)["key"];
	`
	for _, alg := range []string{"RS256", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			password := rand.Text()
			cmd := exec.CommandContext(t.Context(), "php", "-r", export, alg)
			cmd.Stdin = strings.NewReader(password)
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			block, public := pem.Decode(out)
			if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(public) == 0 {
				t.Fatal("PHP did not export a protected PKCS#8 key pair")
			}
			t.Setenv("LUKK_KEY_PASSPHRASE", password)
			t.Setenv("LUKK_PRIVATE_KEY", string(pem.EncodeToMemory(block)))
			t.Setenv("LUKK_PUBLIC_KEY", string(public))
			key, err := signingKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := jwt.New(jwt.GetSigningMethod(alg)).SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := jwt.Parse(raw, func(*jwt.Token) (any, error) {
				return key.(crypto.Signer).Public(), nil
			}, jwt.WithValidMethods([]string{alg})); err != nil {
				t.Fatal(err)
			}
		})
	}
}
