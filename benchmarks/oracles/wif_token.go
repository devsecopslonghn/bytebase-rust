// Loaded as a temporary Go test overlay in the pinned source checkout.
package wif

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	storepb "github.com/bytebase/bytebase/backend/generated-go/store"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestSignedOverlay(t *testing.T) {
	const issuer = "https://issuer.example.invalid"
	now := time.Now()
	config := &storepb.WorkloadIdentityConfig{IssuerUrl: issuer, AllowedAudiences: []string{"api"}, SubjectPattern: "repo:org/*"}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(os.Getenv("TOKEN_OUTPUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	encoder := json.NewEncoder(out)
	for _, alg := range []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.RS512} {
		var private any = rsaKey
		var public any = &rsaKey.PublicKey
		var other any = &ecKey.PublicKey
		if alg == jose.ES256 {
			private, public, other = ecKey, &ecKey.PublicKey, &rsaKey.PublicKey
		}
		for _, name := range []string{"ok", "missing-kid", "unknown-kid", "duplicate", "wrong-key", "wrong-issuer", "array", "empty", "bad-aud", "wrong-sub", "expired", "missing-exp", "bad-exp", "future-iat", "future-nbf", "bad-iat", "bad-nbf", "long", "limit", "altered", "malformed"} {
			keys := []jose.JSONWebKey{{Key: public, KeyID: "local"}}
			options := &jose.SignerOptions{}
			switch name {
			case "missing-kid":
			case "unknown-kid":
				options.WithHeader("kid", "other")
			default:
				options.WithHeader("kid", "local")
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: private}, options)
			if err != nil {
				t.Fatal(err)
			}
			payload := map[string]any{"iss": issuer, "aud": "api", "sub": "repo:org/app", "exp": now.Unix() + 3600}
			switch name {
			case "wrong-key":
				keys[0].Key = other
			case "duplicate":
				keys = append([]jose.JSONWebKey{{Key: other, KeyID: "local"}}, keys...)
			case "wrong-issuer":
				payload["iss"] = issuer + "/"
			case "array":
				payload["aud"] = []string{"test", "api"}
			case "empty":
				payload["aud"] = ""
			case "bad-aud":
				payload["aud"] = []any{"api", 1}
			case "wrong-sub":
				payload["sub"] = "repo:other/app"
			case "expired":
				payload["exp"] = now.Unix() - 60
			case "missing-exp":
				delete(payload, "exp")
			case "bad-exp":
				payload["exp"] = "never"
			case "future-iat":
				payload["iat"] = now.Unix() + 3600
			case "future-nbf":
				payload["nbf"] = now.Unix() + 3600
			case "bad-iat":
				payload["iat"] = true
			case "bad-nbf":
				payload["nbf"] = 1e30
			case "limit", "long":
				value := "repo:org/a" + strings.Repeat("é", 507)
				if name == "long" {
					value += "x"
				}
				payload["sub"] = value
			}
			token, err := jwt.Signed(signer).Claims(payload).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if name == "altered" {
				parts := strings.Split(token, ".")
				parts[1] = "e30"
				token = strings.Join(parts, ".")
			}
			if name == "malformed" {
				token = "invalid"
			}
			setCachedJWKS(&cachedJWKS{jwks: &jose.JSONWebKeySet{Keys: keys}, fetchedAt: now}, "issuer:"+issuer)
			actor, err := ValidateToken(context.Background(), token, config)
			var expected any
			if err == nil {
				expected = []string{actor.Issuer, actor.Subject}
			}
			if err := encoder.Encode(map[string]any{"name": string(alg) + "/" + name, "keys": keys, "token": token, "issuer": issuer, "allowed": config.AllowedAudiences, "pattern": config.SubjectPattern, "now": now.Unix(), "expected": expected}); err != nil {
				t.Fatal(err)
			}
		}
	}
}
