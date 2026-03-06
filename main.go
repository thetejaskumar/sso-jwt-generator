package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func main() {
	// 1. Static RSA Key for reliable testing (prevents cache invalidation issues on restart)
	pemPriv := `-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEAraYjWarXY0Lj6KplN2h7BItzW7lmmtqsAxT2Onn97VnTg8qm
kSjjtuXaeNSrJBfT878nYumCdr5NFC+hxb7ZVISWsDH1D6euWZ/f+4xs2ZhZWSc5
vI9gvAq3mZlrA6da90u3sh2LShMuOa2HygMzpR2zM195G9Wumuo6D3dc8WA2bTlT
Q2c4PqVQvN85fliWoUN+HXSM+F8Gt9hb2xNtecohsyLkQZbcawb0npRa+Q3Gruzc
plJexsmfq/forhXLSdPv7ulaySva+30uOvqdMa57j78aogrOG2msO41U6IEWKZQ4
FDmQ3dfgrMQihoBnj5IQN9B6LKnl++/Mxkb5eQIDAQABAoIBAALlnVFcTZuU/MMK
P1tdSDAbOMwe8QdEU/pOhI0VMUH0ba2VLpIytxnQsS8IMpK3kwxN9BTtBbAqxz5p
ollE2yX90EXAOkZjQGqzsBjnjtP9JqsbbGso49mUlDDhI6077YM9UCM4kEpRZ5lZ
Zm/dqHmTX+9LeHRubCtJcmPaVJfyQUKWeHZVeQ7UuHr4OehTFY5f+IyrAqJKuvfI
yGXNogEHnHtv+EruQxteR7WDZ8myueEWXP/QBrJ/vGRLEddGxVQ29sftRNxtuVKv
tvB5b9u+KEhAxfe4l9r7iWFvP/jDPEr4rl0K4sC1dJVrEq4s1gTqt+xGJ8YlKvQH
etO1JwECgYEA0tghAwo+0myGOJre7keDD6kNUyMJXL6btcLwZ5E2M6A+dX2djvcB
L1AdIT8GeGnRl9gKDlCVzmoSWcoDe0RP7b64yM/9VbWUzU5mNxmWiGmSMbxkl1oO
FdfMiGmgU2A5d9d+alzJG7k4hebovbY1yKTJFAIN5ZCZ6gKgWTLHwfUCgYEA0ta4
EUigbE5FV+SlPVlBayeesWJ7lgIvWlutOA3CbB051fQqjC7TU2+BdNOWAnUL5ES4
y6PbggjKQ7DBCjXOJyWS9W3lR30hkfNnIYty/Rc/j4FPsL71U4ZA9RNW0rM8ccjN
r6eJeytxKMXv+cArqv6Xxh+7Y4ZM6tXGWnqGsvUCgYBql3E5BDj2UH8aptEFTYno
pOJjoVbeWE6H+WFoOnVYbC6nXzYETMOAk9PmNuKihXy8cy/CROM3U1CrrAFOlB6E
ZuMsQloktoPftz7dpEYB+L07/64rBhAQ4uQ4Io43GHJ1L7BtPTM+nMkCiNYo8rEG
Gqi9QLydzhjBwUonThDG8QKBgHBSV6lNiblpUWPruWQfgsx1RQO3NaPK8jMvF+7+
1Y8HWuJyu6AG6ipPAyab+hTBCl7HhbNnTe/OgwLgzVaFJ5iPWeVKcJVPQm0gwNaM
FexjUEdBWpUMhmHC6iQl82E4f4EWuw1TMdjeYeCY4qmpCRqFm5G/IfN5fsy0qoFV
OSFpAoGAPl6FoxY7mJ4rrpF8c33asswRx6MZ/jWB3N+n+bvqsh/h6CZn+EQS5l4j
ToG1gSLdco41+oSyX5QDYMrAteJHhy/nCVFun6xJKHNvYk11/3z/KdGfUbzrYARl
rcT9Sb1WuPqDe5Chv3QyI7U+U+XH0wJ+um49FP/JjGajpRXj3nw=
-----END RSA PRIVATE KEY-----`

	block, _ := pem.Decode([]byte(pemPriv))
	if block == nil {
		log.Fatal("failed to decode PEM block")
	}
	privKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		log.Fatalf("Failed to parse RSA key: %v", err)
	}

	// 2. Create the JWK for the public key
	pubKeyJWK, err := jwk.FromRaw(&privKey.PublicKey)
	if err != nil {
		log.Fatalf("Failed to create JWK from public key: %v", err)
	}
	pubKeyJWK.Set(jwk.KeyIDKey, "test-key-id")
	pubKeyJWK.Set(jwk.AlgorithmKey, jwa.RS256)
	pubKeyJWK.Set(jwk.KeyUsageKey, "sig")

	jwksSet := jwk.NewSet()
	jwksSet.AddKey(pubKeyJWK)

	// Start a local HTTP server to serve the JWKS
	go func() {
		http.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(jwksSet)
		})
		fmt.Println("Serving JWKS at http://host.docker.internal:8081/.well-known/jwks.json")
		log.Fatal(http.ListenAndServe("0.0.0.0:8081", nil))
	}()

	// Give the server a moment to start
	time.Sleep(1 * time.Second)

	// 3. Create a JWT Token
	t, err := jwt.NewBuilder().
		Issuer("http://host.docker.internal:8081").
		Subject("user-123").
		Expiration(time.Now().Add(1*time.Hour)).
		JwtID(fmt.Sprintf("nonce-%d", time.Now().Unix())).
		Claim("email", "sso-test1@example.com").
		Claim("name", "SSO Test User").
		Build()
	if err != nil {
		log.Fatalf("Failed to build JWT: %v", err)
	}

	// 4. Sign the token with the private key
	privKeyJWK, err := jwk.FromRaw(privKey)
	if err != nil {
		log.Fatalf("Failed to create JWK from private key: %v", err)
	}
	privKeyJWK.Set(jwk.KeyIDKey, "test-key-id")

	signedToken, err := jwt.Sign(t, jwt.WithKey(jwa.RS256, privKeyJWK))
	if err != nil {
		log.Fatalf("Failed to sign token: %v", err)
	}

	// 5. Output the command to test Magistrala
	fmt.Println("\n==============================================")
	fmt.Println("Generated JWT Token:")
	fmt.Println(string(signedToken))
	fmt.Println("\nTo test the SSO flow, open the following URL in your browser:")
	fmt.Printf("http://localhost:9002/sso/callback?token=%s\n", string(signedToken))
	fmt.Println("==============================================")
	fmt.Println("Press Ctrl+C to exit and stop the JWKS server.")

	// Keep running to serve JWKS
	select {}
}
