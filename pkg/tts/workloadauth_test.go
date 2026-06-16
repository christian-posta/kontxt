package tts

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── helpers shared by these tests ──────────────────────────────────────

// caJWKSServer spins up an httptest server that publishes the given keypair as
// a JWKS at /keys. Returns the URL and kid.
func caJWKSServer(t *testing.T, key *rsa.PublicKey, kid string) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		nBytes := key.N.Bytes()
		eBytes := big.NewInt(int64(key.E)).Bytes()
		jwks := map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"kid": kid,
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(nBytes),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(jwks)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/keys"
}

// mintSVID signs an SVID-style JWT with the given private key.
func mintSVID(t *testing.T, key *rsa.PrivateKey, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	require.NoError(t, err)
	return s
}

// jwkFromRSA produces the JWK representation of an RSA public key.
func jwkFromRSA(key *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

// rfc7638 returns the JWK thumbprint for an RSA public key (matches the
// canonical algorithm in workloadauth.go).
func rfc7638(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()
	jkt, err := jwkThumbprint(jwkFromRSA(key))
	require.NoError(t, err)
	return jkt
}

// mintWPT signs a WPT JWT with the given holder key.
func mintWPT(t *testing.T, holder *rsa.PrivateKey, htm, htu string, iat int64) string {
	t.Helper()
	jwk := jwkFromRSA(&holder.PublicKey)
	claims := jwt.MapClaims{
		"htm": htm,
		"htu": htu,
		"iat": iat,
		"jti": uuid.New().String(),
		"aud": "http://kontxt.local",
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["typ"] = "wpt+jwt"
	tok.Header["jwk"] = jwk
	s, err := tok.SignedString(holder)
	require.NoError(t, err)
	return s
}

// buildRequestWithActor builds a token-exchange request with an actor_token
// form param and (optionally) an X-WIMSE-WPT header.
func buildRequestWithActor(actorToken, wpt string) *http.Request {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {"unused-in-this-test"},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:txn_token"},
		"scope":                {"read:data"},
		"actor_token":          {actorToken},
		"actor_token_type":     {"urn:ietf:params:oauth:token-type:jwt"},
	}
	req := httptest.NewRequest(http.MethodPost, "http://kontxt.local/token_endpoint", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if wpt != "" {
		req.Header.Set("X-WIMSE-WPT", wpt)
	}
	req.Host = "kontxt.local"
	return req
}

// ── HeaderWorkloadAuthenticator ────────────────────────────────────────

func TestHeaderWorkloadAuthenticator_ReturnsHeader(t *testing.T) {
	a := HeaderWorkloadAuthenticator{}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Kontxt-Workload", "spiffe://example/agent")
	wl, err := a.AuthenticateWorkload(req)
	require.NoError(t, err)
	assert.Equal(t, "spiffe://example/agent", wl)
}

func TestHeaderWorkloadAuthenticator_FallbackToAuthorization(t *testing.T) {
	a := HeaderWorkloadAuthenticator{}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer something")
	wl, err := a.AuthenticateWorkload(req)
	require.NoError(t, err)
	assert.Equal(t, "authenticated-workload", wl)
}

func TestHeaderWorkloadAuthenticator_Unknown(t *testing.T) {
	a := HeaderWorkloadAuthenticator{}
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	wl, err := a.AuthenticateWorkload(req)
	require.NoError(t, err)
	assert.Equal(t, "unknown", wl)
}

// ── JWTSVIDWorkloadAuthenticator: positive path ────────────────────────

func TestJWTSVIDAuthenticator_ValidSVID_NoPoP_ReturnsSub(t *testing.T) {
	caPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")

	holderPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jkt := rfc7638(t, &holderPriv.PublicKey)

	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test",
		"sub": "spiffe://harness/agent_a",
		"aud": "kontxt",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})

	a, err := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL:        jwksURL,
		ExpectedIssuer: "http://workload-ca.test",
		Audience:       "kontxt",
		RequirePoP:     false,
	})
	require.NoError(t, err)

	req := buildRequestWithActor(svid, "")
	wl, err := a.AuthenticateWorkload(req)
	require.NoError(t, err)
	assert.Equal(t, "spiffe://harness/agent_a", wl)
}

func TestJWTSVIDAuthenticator_ValidSVID_AndWPT_PoP_OK(t *testing.T) {
	caPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")

	holderPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jkt := rfc7638(t, &holderPriv.PublicKey)

	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test",
		"sub": "spiffe://harness/agent_a",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})
	wpt := mintWPT(t, holderPriv, "POST", "http://kontxt.local/token_endpoint", time.Now().Unix())

	a, err := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL:        jwksURL,
		ExpectedIssuer: "http://workload-ca.test",
		RequirePoP:     true,
	})
	require.NoError(t, err)

	req := buildRequestWithActor(svid, wpt)
	wl, err := a.AuthenticateWorkload(req)
	require.NoError(t, err)
	assert.Equal(t, "spiffe://harness/agent_a", wl)
}

// ── JWTSVIDWorkloadAuthenticator: negative paths ───────────────────────

func TestJWTSVIDAuthenticator_MissingActorToken(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "iss",
	})
	form := url.Values{"grant_type": {"x"}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing actor_token")
}

func TestJWTSVIDAuthenticator_SVID_WrongIssuer(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://attacker/",
		"sub": "spiffe://harness/agent_a",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
	})
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test",
	})
	req := buildRequestWithActor(svid, "")
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
}

func TestJWTSVIDAuthenticator_SVID_WrongAudience(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test",
		"sub": "spiffe://harness/agent_a",
		"aud": "some-other-service",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
	})
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test", Audience: "kontxt",
	})
	req := buildRequestWithActor(svid, "")
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "aud")
}

func TestJWTSVIDAuthenticator_SVID_SignedByDifferentKey_Rejected(t *testing.T) {
	// JWKS publishes caPub; SVID is actually signed by attackerPriv. Should fail.
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	attackerPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	svid := mintSVID(t, attackerPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test",
		"sub": "spiffe://harness/agent_a",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
	})
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test",
	})
	req := buildRequestWithActor(svid, "")
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
}

func TestJWTSVIDAuthenticator_PoP_ForgedWPT_Rejected(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	holderPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jkt := rfc7638(t, &holderPriv.PublicKey)

	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test",
		"sub": "spiffe://harness/agent_a",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})

	// Attacker has a DIFFERENT key and tries to mint a WPT.
	attackerPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	forgedWPT := mintWPT(t, attackerPriv, "POST", "http://kontxt.local/token_endpoint", time.Now().Unix())

	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test", RequirePoP: true,
	})
	req := buildRequestWithActor(svid, forgedWPT)
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "thumbprint")
}

func TestJWTSVIDAuthenticator_PoP_MissingWPT_Rejected(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	holderPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jkt := rfc7638(t, &holderPriv.PublicKey)
	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test", "sub": "spiffe://harness/x",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test", RequirePoP: true,
	})
	req := buildRequestWithActor(svid, "")
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WPT")
}

func TestJWTSVIDAuthenticator_PoP_WrongHTU_Rejected(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	holderPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jkt := rfc7638(t, &holderPriv.PublicKey)
	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test", "sub": "spiffe://harness/x",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})
	// WPT signed for a different URL.
	wpt := mintWPT(t, holderPriv, "POST", "http://attacker.example/relay", time.Now().Unix())
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test", RequirePoP: true,
	})
	req := buildRequestWithActor(svid, wpt)
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "htu")
}

func TestJWTSVIDAuthenticator_PoP_StaleIAT_Rejected(t *testing.T) {
	caPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwksURL := caJWKSServer(t, &caPriv.PublicKey, "ca-kid-1")
	holderPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	jkt := rfc7638(t, &holderPriv.PublicKey)
	svid := mintSVID(t, caPriv, "ca-kid-1", jwt.MapClaims{
		"iss": "http://workload-ca.test", "sub": "spiffe://harness/x",
		"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
		"cnf": map[string]any{"jkt": jkt},
	})
	// WPT iat 1 hour in the past.
	wpt := mintWPT(t, holderPriv, "POST", "http://kontxt.local/token_endpoint", time.Now().Add(-time.Hour).Unix())
	a, _ := NewJWTSVIDWorkloadAuthenticator(JWTSVIDConfig{
		JWKSURL: jwksURL, ExpectedIssuer: "http://workload-ca.test", RequirePoP: true,
		PoPMaxAgeSeconds: 30,
	})
	req := buildRequestWithActor(svid, wpt)
	_, err := a.AuthenticateWorkload(req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "iat")
}

// ── RFC 7638 thumbprint sanity ─────────────────────────────────────────

func TestJWKThumbprint_RFC7638_DeterministicAndCanonical(t *testing.T) {
	// Two JWK maps differing only in key order must produce the same thumbprint.
	jwk1 := map[string]any{"kty": "RSA", "n": "n1", "e": "AQAB"}
	jwk2 := map[string]any{"e": "AQAB", "kty": "RSA", "n": "n1"}
	jkt1, err := jwkThumbprint(jwk1)
	require.NoError(t, err)
	jkt2, err := jwkThumbprint(jwk2)
	require.NoError(t, err)
	assert.Equal(t, jkt1, jkt2)
	// Different n → different thumbprint.
	jwk3 := map[string]any{"kty": "RSA", "n": "n2", "e": "AQAB"}
	jkt3, _ := jwkThumbprint(jwk3)
	assert.NotEqual(t, jkt1, jkt3)
}

// ── server-side htu reconstruction ─────────────────────────────────────

func TestServerSideHTU_UsesHostHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://internal-ip:9098/token_endpoint", nil)
	req.Host = "kontxt:8080"
	assert.Equal(t, "http://kontxt:8080/token_endpoint", serverSideHTU(req))
}

func TestServerSideHTU_RespectsForwardedProto(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://kontxt:8080/token_endpoint", nil)
	req.Host = "kontxt.example"
	req.Header.Set("X-Forwarded-Proto", "https")
	assert.Equal(t, "https://kontxt.example/token_endpoint", serverSideHTU(req))
}

// ── helper for tests that want a stub TTS handler with our authenticator ──

// makeMinimalHandler wires a Handler with a no-op subject authenticator and
// the given workload authenticator. Used to test handler-integration.
//
// Currently unused outside this file; reserved for follow-on integration
// tests. Keep it (and reference it) so the package builds cleanly.
var _ = makeMinimalHandler

func makeMinimalHandler(t *testing.T, wa WorkloadAuthenticator) *Handler {
	t.Helper()
	// We don't actually need a real router or key manager for unit tests of
	// the workload authenticator; this stub exists for future expansion.
	return &Handler{workloadAuth: wa, issuer: "https://kontxt.test", trustDomain: "harness.local", lifetime: 60 * time.Second}
}

// Keep the import set referenced so `go vet` doesn't complain about unused
// imports across edits.
var _ = fmt.Sprintf
