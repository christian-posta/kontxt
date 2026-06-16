package tts

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// WorkloadAuthenticator extracts the identity of the workload that initiated
// an exchange request. The returned id is treated as authoritative for the
// act.sub and agentic_ctx.current_actor claims in the issued TxToken.
//
// Two implementations:
//   - HeaderWorkloadAuthenticator (default): reads X-Kontxt-Workload, returns
//     it as-is. Trusts the caller — adequate for in-cluster service-mesh
//     deployments where the ingress already authenticated the workload.
//   - JWTSVIDWorkloadAuthenticator: requires the caller to present a JWT-SVID
//     as `actor_token` (RFC 8693 §2.1) and optionally a Workload Proof Token
//     in the X-WIMSE-WPT header. Cryptographically anchors the identity in a
//     configured trust domain (e.g., a WIMSE workload-CA).
type WorkloadAuthenticator interface {
	AuthenticateWorkload(r *http.Request) (workloadID string, err error)
}

// ── header authenticator ────────────────────────────────────────────────

// HeaderWorkloadAuthenticator preserves the original behavior: trust whatever
// the caller puts in X-Kontxt-Workload (or "unknown" if absent). Never errs.
type HeaderWorkloadAuthenticator struct{}

func (HeaderWorkloadAuthenticator) AuthenticateWorkload(r *http.Request) (string, error) {
	if wl := r.Header.Get("X-Kontxt-Workload"); wl != "" {
		return wl, nil
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return "authenticated-workload", nil
	}
	return "unknown", nil
}

// ── jwt-svid authenticator (RFC 8693 actor_token + optional WPT) ────────

// JWTSVIDConfig configures workload authentication via a JWT-SVID actor_token.
type JWTSVIDConfig struct {
	// JWKSURL is the URL where the workload trust domain publishes signing keys
	// for verifying SVIDs (e.g., a WIMSE workload-CA's /keys endpoint).
	JWKSURL string `yaml:"jwksUrl"`
	// ExpectedIssuer is the `iss` claim that incoming SVIDs must carry.
	ExpectedIssuer string `yaml:"expectedIssuer"`
	// Audience, when set, requires the SVID's `aud` to include this value.
	// Useful to scope SVIDs specifically to kontxt rather than the whole
	// trust domain.
	Audience string `yaml:"audience,omitempty"`
	// RequirePoP, when true, mandates a Workload Proof Token in the
	// X-WIMSE-WPT request header. The WPT must be signed by the holder
	// key whose RFC 7638 thumbprint matches the SVID's cnf.jkt, and must
	// bind to the request's method + URL.
	RequirePoP bool `yaml:"requirePoP,omitempty"`
	// PoPMaxAgeSeconds is the freshness window for the WPT's iat. Default 30s.
	PoPMaxAgeSeconds int `yaml:"popMaxAgeSeconds,omitempty"`
}

// JWTSVIDWorkloadAuthenticator verifies an actor_token JWT-SVID against the
// configured trust-domain JWKS. When RequirePoP is set, also validates a WPT.
type JWTSVIDWorkloadAuthenticator struct {
	cfg JWTSVIDConfig

	// JWKS cache (keyed by `kid`).
	keys   map[string]*rsa.PublicKey
	keysMu sync.RWMutex

	client *http.Client
}

// NewJWTSVIDWorkloadAuthenticator constructs a JWT-SVID authenticator.
// JWKS keys are fetched lazily on the first verify.
func NewJWTSVIDWorkloadAuthenticator(cfg JWTSVIDConfig) (*JWTSVIDWorkloadAuthenticator, error) {
	if cfg.JWKSURL == "" {
		return nil, errors.New("workloadAuth.jwtSvid.jwksUrl is required")
	}
	if cfg.ExpectedIssuer == "" {
		return nil, errors.New("workloadAuth.jwtSvid.expectedIssuer is required")
	}
	if cfg.PoPMaxAgeSeconds == 0 {
		cfg.PoPMaxAgeSeconds = 30
	}
	return &JWTSVIDWorkloadAuthenticator{
		cfg:    cfg,
		keys:   make(map[string]*rsa.PublicKey),
		client: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

// AuthenticateWorkload verifies the actor_token (and WPT if required) and
// returns the verified workload id (the SVID's `sub` claim).
func (a *JWTSVIDWorkloadAuthenticator) AuthenticateWorkload(r *http.Request) (string, error) {
	// Form params live in r.PostForm after ParseForm. The handler already
	// calls ParseForm before reaching us, but be defensive — calling
	// ParseForm twice is a no-op.
	if err := r.ParseForm(); err != nil {
		return "", fmt.Errorf("parsing form: %w", err)
	}

	actorToken := r.PostFormValue("actor_token")
	if actorToken == "" {
		return "", errors.New("missing actor_token (jwt-svid mode requires the caller to present a workload SVID)")
	}
	actorTokenType := r.PostFormValue("actor_token_type")
	if actorTokenType != "" && actorTokenType != "urn:ietf:params:oauth:token-type:jwt" {
		return "", fmt.Errorf("unsupported actor_token_type %q (expected urn:ietf:params:oauth:token-type:jwt)", actorTokenType)
	}

	// 1. Verify SVID signature + iss + exp.
	svid, err := jwt.Parse(actorToken, a.keyFunc, jwt.WithIssuer(a.cfg.ExpectedIssuer))
	if err != nil {
		return "", fmt.Errorf("verifying actor_token: %w", err)
	}
	mc, ok := svid.Claims.(jwt.MapClaims)
	if !ok {
		return "", errors.New("actor_token claims unexpected type")
	}

	// 2. Verify SVID audience (if configured).
	if a.cfg.Audience != "" {
		audOK := false
		auds, _ := mc.GetAudience()
		for _, aud := range auds {
			if aud == a.cfg.Audience {
				audOK = true
				break
			}
		}
		if !audOK {
			return "", fmt.Errorf("actor_token aud %v does not include %q", auds, a.cfg.Audience)
		}
	}

	// 3. Extract sub.
	sub, _ := mc["sub"].(string)
	if sub == "" {
		return "", errors.New("actor_token missing sub claim")
	}

	// 4. If RequirePoP, verify the WPT against the SVID's cnf.jkt.
	if a.cfg.RequirePoP {
		cnf, _ := mc["cnf"].(map[string]any)
		expectedJKT, _ := cnf["jkt"].(string)
		if expectedJKT == "" {
			return "", errors.New("RequirePoP set but actor_token has no cnf.jkt")
		}
		if err := a.verifyWPT(r, expectedJKT); err != nil {
			return "", fmt.Errorf("verifying WPT: %w", err)
		}
	}

	return sub, nil
}

// verifyWPT validates the X-WIMSE-WPT header against the SVID's cnf.jkt.
//
// The WPT must:
//   - Have its embedded `jwk` header thumbprint (RFC 7638) match expectedJKT
//   - Verify against that jwk
//   - Carry htm = request.Method
//   - Carry htu = request URL reconstructed from Host header (matches the
//     same trap as Starlette: r.URL.Host is empty on server-side requests;
//     the Host header is what the client actually used)
//   - Have iat within PoPMaxAgeSeconds of now
func (a *JWTSVIDWorkloadAuthenticator) verifyWPT(r *http.Request, expectedJKT string) error {
	wpt := r.Header.Get("X-WIMSE-WPT")
	if wpt == "" {
		return errors.New("X-WIMSE-WPT header missing")
	}

	// Parse unverified to get the embedded jwk header.
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(wpt, jwt.MapClaims{})
	if err != nil {
		return fmt.Errorf("malformed WPT: %w", err)
	}
	jwkRaw, ok := parsed.Header["jwk"].(map[string]any)
	if !ok {
		return errors.New("WPT header has no embedded jwk")
	}

	gotJKT, err := jwkThumbprint(jwkRaw)
	if err != nil {
		return fmt.Errorf("computing WPT jwk thumbprint: %w", err)
	}
	if gotJKT != expectedJKT {
		return fmt.Errorf("WPT jwk thumbprint %q does not match SVID cnf.jkt %q", gotJKT, expectedJKT)
	}

	wptKey, err := rsaPubFromJWK(jwkRaw)
	if err != nil {
		return fmt.Errorf("decoding WPT jwk: %w", err)
	}

	verified, err := jwt.Parse(wpt, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("WPT must be RS256, got %v", t.Header["alg"])
		}
		return wptKey, nil
	})
	if err != nil {
		return fmt.Errorf("WPT signature: %w", err)
	}
	wmc := verified.Claims.(jwt.MapClaims)

	htm, _ := wmc["htm"].(string)
	if !strings.EqualFold(htm, r.Method) {
		return fmt.Errorf("WPT htm %q does not match request method %q", htm, r.Method)
	}

	htu, _ := wmc["htu"].(string)
	expectedHTU := serverSideHTU(r)
	if htu != expectedHTU {
		return fmt.Errorf("WPT htu %q does not match request URL %q", htu, expectedHTU)
	}

	iatF, _ := wmc["iat"].(float64)
	iat := int64(iatF)
	now := time.Now().Unix()
	age := now - iat
	if age < 0 {
		age = -age
	}
	if age > int64(a.cfg.PoPMaxAgeSeconds) {
		return fmt.Errorf("WPT iat %d outside %ds freshness window (now=%d)", iat, a.cfg.PoPMaxAgeSeconds, now)
	}

	return nil
}

// keyFunc returns the RSA public key for an incoming SVID, fetching the JWKS
// on cache miss.
func (a *JWTSVIDWorkloadAuthenticator) keyFunc(t *jwt.Token) (any, error) {
	if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
		return nil, fmt.Errorf("SVID must be RS256, got %v", t.Header["alg"])
	}
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, errors.New("SVID header has no kid")
	}

	a.keysMu.RLock()
	k, ok := a.keys[kid]
	a.keysMu.RUnlock()
	if ok {
		return k, nil
	}
	if err := a.fetchJWKS(); err != nil {
		return nil, fmt.Errorf("fetching workload JWKS: %w", err)
	}
	a.keysMu.RLock()
	k, ok = a.keys[kid]
	a.keysMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("workload-CA JWKS has no key for kid %q", kid)
	}
	return k, nil
}

// fetchJWKS pulls the configured JWKS URL and populates the key cache.
func (a *JWTSVIDWorkloadAuthenticator) fetchJWKS() error {
	resp, err := a.client.Get(a.cfg.JWKSURL)
	if err != nil {
		return fmt.Errorf("get %s: %w", a.cfg.JWKSURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint %s returned status %d", a.cfg.JWKSURL, resp.StatusCode)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("decoding JWKS: %w", err)
	}
	a.keysMu.Lock()
	defer a.keysMu.Unlock()
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		eInt := 0
		for _, b := range eBytes {
			eInt = eInt<<8 + int(b)
		}
		a.keys[k.Kid] = &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		}
	}
	return nil
}

// ── helpers (RFC 7638 thumbprint, JWK→RSA key, server-side htu) ─────────

// jwkThumbprint returns the RFC 7638 SHA-256 thumbprint of a JWK,
// base64url-encoded (no padding). For RSA only required fields are
// considered: {e, kty, n} in lexicographic order.
func jwkThumbprint(jwk map[string]any) (string, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "RSA":
		e, _ := jwk["e"].(string)
		n, _ := jwk["n"].(string)
		if e == "" || n == "" {
			return "", errors.New("RSA jwk missing e or n")
		}
		canon := map[string]string{"e": e, "kty": "RSA", "n": n}
		return canonicalThumbprint(canon)
	case "EC":
		crv, _ := jwk["crv"].(string)
		x, _ := jwk["x"].(string)
		y, _ := jwk["y"].(string)
		if crv == "" || x == "" || y == "" {
			return "", errors.New("EC jwk missing crv/x/y")
		}
		canon := map[string]string{"crv": crv, "kty": "EC", "x": x, "y": y}
		return canonicalThumbprint(canon)
	default:
		return "", fmt.Errorf("unsupported jwk kty %q for thumbprint", kty)
	}
}

// canonicalThumbprint computes the thumbprint over a map by emitting it as
// JSON with sorted keys and no whitespace (the RFC 7638 canonical form).
func canonicalThumbprint(canon map[string]string) (string, error) {
	keys := make([]string, 0, len(canon))
	for k := range canon {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		vb, _ := json.Marshal(canon[k])
		b.Write(vb)
	}
	b.WriteByte('}')
	sum := sha256.Sum256([]byte(b.String()))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// rsaPubFromJWK builds an *rsa.PublicKey from a JWK's n/e (base64url, no pad).
func rsaPubFromJWK(jwk map[string]any) (*rsa.PublicKey, error) {
	nStr, _ := jwk["n"].(string)
	eStr, _ := jwk["e"].(string)
	if nStr == "" || eStr == "" {
		return nil, errors.New("jwk missing n or e")
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(nStr)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(eStr)
	if err != nil {
		return nil, err
	}
	eInt := 0
	for _, b := range eBytes {
		eInt = eInt<<8 + int(b)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: eInt}, nil
}

// serverSideHTU reconstructs the request URL the way the WPT signer saw it.
// The client signs scheme://Host/path; on the server side the listening socket
// address isn't necessarily the same as the Host the client used (same trap as
// in the harness's Python wimse plane).
func serverSideHTU(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}
