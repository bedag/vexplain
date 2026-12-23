/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"time"
)

const (
	// issuer is the stand-in's issuer, which its tokens and its discovery name. vexplain-mcp finds the discovery at
	// the stand-in's Service, by the discoveryURL of its sign-in file.
	issuer = "https://idp.example"
	// keyID names the stand-in's one key.
	keyID = "e2e"
	// tokenLifetime is how long a token of the stand-in holds: longer than a spec that signs in.
	tokenLifetime = 15 * time.Minute
)

// newIdP returns the stand-in of an identity provider: its discovery, its keys, and at /token?name=&group= a token
// for the audience vexplain-mcp with that name and those groups. It signs with a key of its process, so its tokens end
// with its pod. It asks nobody who they are, which only the suite's own cluster can afford.
func newIdP() (http.Handler, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		here := "https://" + r.Host
		writeJSON(w, map[string]any{
			"issuer":                                issuer,
			"jwks_uri":                              here + "/keys",
			"authorization_endpoint":                here + "/authorize",
			"token_endpoint":                        here + "/token",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": keyID,
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if name == "" {
			http.Error(w, "name the person: /token?name=", http.StatusBadRequest)
			return
		}
		now := time.Now()
		token, err := signed(key, map[string]any{
			"iss": issuer, "aud": "vexplain-mcp", "sub": name, "iat": now.Unix(), "exp": now.Add(tokenLifetime).Unix(),
			"preferred_username": name, "groups": r.URL.Query()["group"],
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(token))
	})
	return mux, nil
}

// signed returns a JWT of claims, signed with key under keyID.
func signed(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"` + keyID + `"}`))
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
