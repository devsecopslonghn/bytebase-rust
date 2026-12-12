// Temporary test overlay. The key set comes from verify_wif_token's ephemeral signer.
package wif

import (
	"encoding/json"
	"os"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func init() {
	data, err := os.ReadFile(os.Getenv("FIXTURE_KEYS"))
	if err != nil {
		panic(err)
	}
	var keys jose.JSONWebKeySet
	if err := json.Unmarshal(data, &keys); err != nil {
		panic(err)
	}
	setCachedJWKS(&cachedJWKS{jwks: &keys, fetchedAt: time.Now()}, "issuer:https://issuer.example.invalid")
}
