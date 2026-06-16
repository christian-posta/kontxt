package tts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aramase/kontxt/pkg/authn"
	"github.com/aramase/kontxt/pkg/keys"
	"github.com/aramase/kontxt/pkg/token"
)

// TokenVerifier verifies a TxToken JWT and returns its claims. The handler
// uses this for token-replacement requests (subject_token_type=txn_token).
// Implemented by *verify.Verifier (JWKS-over-HTTP) and by the TTS's own
// in-process verifier backed by keys.Manager.
type TokenVerifier interface {
	Verify(ctx context.Context, tokenString string) (*token.Claims, error)
}

// Handler processes RFC 8693 token exchange requests and issues TxTokens.
type Handler struct {
	router       *authn.Router
	keyManager   *keys.Manager
	verifier     TokenVerifier         // for token replacement (verifying existing TxTokens)
	workloadAuth WorkloadAuthenticator // authenticates the requesting workload (header or JWT-SVID)
	issuer       string
	trustDomain  string
	lifetime     time.Duration
	// issuanceRules holds the current compiled rule set. Stored as an
	// atomic.Pointer so SetIssuanceRules (called from the rule-streaming
	// goroutine) and ServeHTTP (called from the HTTP server's request
	// goroutines) can read/swap the slice without locks or data races.
	// The pointed-to slice is treated as immutable; updates replace the
	// pointer with a fresh slice rather than mutating in place.
	issuanceRules atomic.Pointer[[]IssuanceRule]
}

// NewHandler creates a new token exchange handler. The workload authenticator
// defaults to HeaderWorkloadAuthenticator (preserves pre-WIMSE-extension behavior);
// callers can override via SetWorkloadAuthenticator.
func NewHandler(router *authn.Router, keyManager *keys.Manager, issuer, trustDomain string, lifetime time.Duration) *Handler {
	return &Handler{
		router:       router,
		keyManager:   keyManager,
		workloadAuth: HeaderWorkloadAuthenticator{},
		issuer:       issuer,
		trustDomain:  trustDomain,
		lifetime:     lifetime,
	}
}

// SetVerifier sets the TxToken verifier for token replacement support.
func (h *Handler) SetVerifier(v TokenVerifier) {
	h.verifier = v
}

// SetWorkloadAuthenticator overrides the workload authenticator. Set this to
// a JWTSVIDWorkloadAuthenticator to enforce that callers present a verifiable
// WIMSE JWT-SVID (and optionally a Workload Proof Token) as `actor_token`.
func (h *Handler) SetWorkloadAuthenticator(wa WorkloadAuthenticator) {
	h.workloadAuth = wa
}

// SetIssuanceRules atomically replaces the compiled issuance rules evaluated
// before token issuance. Safe to call concurrently with ServeHTTP. The rules
// slice and every IssuanceRule.TargetNamespaces slice are deep-copied so the
// caller can reuse or mutate its inputs without affecting the stored snapshot.
func (h *Handler) SetIssuanceRules(rules []IssuanceRule) {
	snapshot := make([]IssuanceRule, len(rules))
	for i, r := range rules {
		if r.TargetNamespaces != nil {
			ns := make([]string, len(r.TargetNamespaces))
			copy(ns, r.TargetNamespaces)
			r.TargetNamespaces = ns
		}
		snapshot[i] = r
	}
	h.issuanceRules.Store(&snapshot)
}

// loadIssuanceRules returns the current rule set, or nil if none have been set.
func (h *Handler) loadIssuanceRules() []IssuanceRule {
	if p := h.issuanceRules.Load(); p != nil {
		return *p
	}
	return nil
}

// TokenExchangeRequest represents the parsed RFC 8693 token exchange parameters.
type TokenExchangeRequest struct {
	GrantType          string
	SubjectToken       string
	SubjectTokenType   string
	RequestedTokenType string
	Audience           string
	Scope              string
	RequestDetails     map[string]any // becomes tctx
	RequestContext     map[string]any // becomes rctx
}

// TokenExchangeResponse is the RFC 8693 token exchange response.
type TokenExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
}

// ErrorResponse is the OAuth 2.0 error response.
type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// ServeHTTP handles the token exchange endpoint.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
		return
	}

	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "failed to parse form")
		return
	}

	req, err := h.parseRequest(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	// Dispatch: token replacement vs new token issuance
	if req.SubjectTokenType == token.SubjectTokenTypeTxnToken {
		h.handleReplacement(w, r, req)
		return
	}

	// Validate the subject token via the authenticator router
	subjectInfo, err := h.router.Authenticate(r.Context(), req.SubjectToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", err.Error())
		return
	}

	workloadID, err := h.workloadAuth.AuthenticateWorkload(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_workload", err.Error())
		return
	}

	// Evaluate CEL issuance rules (if configured)
	if rules := h.loadIssuanceRules(); len(rules) > 0 {
		ictx := &IssuanceContext{
			Subject:    subjectInfo.Subject,
			Scope:      req.Scope,
			Tctx:       req.RequestDetails,
			Rctx:       req.RequestContext,
			Workload:   workloadID,
			WorkloadNS: "", // populated by ext auth adapter in production
		}
		if err := EvaluateIssuanceRules(rules, ictx); err != nil {
			writeError(w, http.StatusForbidden, "policy_denied", err.Error())
			return
		}
	}

	// Build the TxToken claims
	claims := token.Claims{
		Issuer:             h.issuer,
		Audience:           h.trustDomain,
		Subject:            subjectInfo.Subject,
		Scope:              req.Scope,
		RequestingWorkload: workloadID,
		TransactionContext: req.RequestDetails,
		RequesterContext:   req.RequestContext,
	}

	// draft-araut-oauth-transaction-tokens-for-agents-02 (§3.5.1):
	// when the caller declared its agent identity via X-Kontxt-Workload,
	// populate the agents-extension claims. At initial issuance the same
	// identity fills act.sub, agentic_ctx.current_actor, and
	// agentic_ctx.originator; HopCount starts at 1.
	if workloadID != "" && workloadID != "unknown" && workloadID != "authenticated-workload" {
		claims.Act = &token.ActClaim{Sub: workloadID}
		claims.AgenticContext = &token.AgenticContext{
			CurrentActor: workloadID,
			Originator:   workloadID,
			ChainMetadata: token.ChainMetadata{
				HopCount:          1,
				MinAssuranceLevel: r.FormValue("min_assurance_level"),
			},
		}
	}

	h.signAndRespond(w, claims)
}

// handleReplacement handles token replacement: exchanges an existing TxToken for a
// narrower-scoped one. Preserves the `txn` claim for audit correlation.
func (h *Handler) handleReplacement(w http.ResponseWriter, r *http.Request, req *TokenExchangeRequest) {
	// Verify the existing TxToken
	if h.verifier == nil {
		writeError(w, http.StatusInternalServerError, "server_error", "token replacement not configured (no verifier)")
		return
	}

	existingClaims, err := h.verifier.Verify(r.Context(), req.SubjectToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", fmt.Sprintf("existing TxToken verification failed: %v", err))
		return
	}

	// Validate that requested scope is a subset of the existing scope
	if !isScopeSubset(req.Scope, existingClaims.Scope) {
		writeError(w, http.StatusForbidden, "invalid_scope",
			fmt.Sprintf("requested scope %q is not a subset of existing scope %q", req.Scope, existingClaims.Scope))
		return
	}

	workloadID, err := h.workloadAuth.AuthenticateWorkload(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_workload", err.Error())
		return
	}

	// draft-araut §3.3.1: when the existing TxToken carries the agents
	// extension, req_wl is a COMMA-SEPARATED chain — we append, not replace.
	// Base-draft-only inbound tokens keep the previous single-valued behavior.
	nextReqWl := workloadID
	if existingClaims.AgenticContext != nil && existingClaims.RequestingWorkload != "" {
		nextReqWl = existingClaims.RequestingWorkload + "," + workloadID
	}

	// Build replacement TxToken — preserve txn, sub, tctx, rctx from original
	claims := token.Claims{
		Issuer:             h.issuer,
		Audience:           h.trustDomain,
		TransactionID:      existingClaims.TransactionID,      // PRESERVE txn
		Subject:            existingClaims.Subject,            // PRESERVE sub
		Scope:              req.Scope,                         // NARROWED scope
		RequestingWorkload: nextReqWl,                         // APPENDED req_wl (or replaced if base-only)
		TransactionContext: existingClaims.TransactionContext, // PRESERVE tctx
		RequesterContext:   existingClaims.RequesterContext,   // PRESERVE rctx
		Act:                existingClaims.Act,                // PRESERVE act (§3.3.1: MUST NOT modify)
	}

	// draft-araut §3.3.1: update agentic_ctx on replacement when the caller
	// is an agent. current_actor moves to the new requester; originator and
	// the rest of the chain are preserved; hop_count += 1; min_assurance_level
	// (if both sides have it) is recomputed as min(existing, new) — monotonic
	// attenuation (§4.2). When the existing token had no agentic_ctx (issued
	// in base-draft-only mode), we leave the replacement base-draft-only too.
	if existingClaims.AgenticContext != nil {
		next := *existingClaims.AgenticContext // shallow copy of the existing context
		next.CurrentActor = workloadID
		next.ChainMetadata.HopCount = existingClaims.AgenticContext.ChainMetadata.HopCount + 1
		if newAssurance := r.FormValue("min_assurance_level"); newAssurance != "" &&
			next.ChainMetadata.MinAssuranceLevel != "" {
			next.ChainMetadata.MinAssuranceLevel = minAssurance(next.ChainMetadata.MinAssuranceLevel, newAssurance)
		}
		claims.AgenticContext = &next
	}

	h.signAndRespond(w, claims)
}

// minAssurance returns the monotonically-lower of two assurance level strings.
// Per draft-araut §4.2 the value is opaque to the spec, but a useful ordering
// for the demo is: low < medium < high. Unknown strings sort last (= effectively
// "treat as low" — safer default). Documented as a configurable extension point.
func minAssurance(existing, candidate string) string {
	order := map[string]int{"low": 0, "medium": 1, "high": 2}
	e, eok := order[existing]
	c, cok := order[candidate]
	if !eok && !cok {
		return existing // both unknown — keep what was there
	}
	if !eok {
		return existing
	}
	if !cok {
		return candidate
	}
	if c < e {
		return candidate
	}
	return existing
}

// signAndRespond signs the TxToken and writes the RFC 8693 response.
func (h *Handler) signAndRespond(w http.ResponseWriter, claims token.Claims) {
	signingKey, kid := h.keyManager.SigningKey()
	txToken, err := token.New(claims, signingKey, kid, h.lifetime)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to create transaction token")
		return
	}

	// Return the RFC 8693 token exchange response
	resp := TokenExchangeResponse{
		AccessToken:     txToken,
		IssuedTokenType: token.RequestedTokenType,
		TokenType:       "N_A",
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}

// parseRequest extracts and validates the RFC 8693 token exchange parameters.
func (h *Handler) parseRequest(r *http.Request) (*TokenExchangeRequest, error) {
	grantType := r.FormValue("grant_type")
	if grantType != token.GrantType {
		return nil, fmt.Errorf("unsupported grant_type: %s", grantType)
	}

	subjectToken := r.FormValue("subject_token")
	if subjectToken == "" {
		return nil, fmt.Errorf("subject_token is required")
	}

	subjectTokenType := r.FormValue("subject_token_type")
	if subjectTokenType == "" {
		return nil, fmt.Errorf("subject_token_type is required")
	}

	requestedTokenType := r.FormValue("requested_token_type")
	if requestedTokenType != token.RequestedTokenType {
		return nil, fmt.Errorf("unsupported requested_token_type: %s", requestedTokenType)
	}

	scope := r.FormValue("scope")
	if scope == "" {
		return nil, fmt.Errorf("scope is required")
	}

	req := &TokenExchangeRequest{
		GrantType:          grantType,
		SubjectToken:       subjectToken,
		SubjectTokenType:   subjectTokenType,
		RequestedTokenType: requestedTokenType,
		Audience:           r.FormValue("audience"),
		Scope:              scope,
	}

	// Parse optional request_details → tctx
	if rd := r.FormValue("request_details"); rd != "" {
		var details map[string]any
		if err := json.Unmarshal([]byte(rd), &details); err != nil {
			return nil, fmt.Errorf("invalid request_details JSON: %w", err)
		}
		req.RequestDetails = details
	}

	// Parse optional request_context → rctx
	if rc := r.FormValue("request_context"); rc != "" {
		var ctx map[string]any
		if err := json.Unmarshal([]byte(rc), &ctx); err != nil {
			return nil, fmt.Errorf("invalid request_context JSON: %w", err)
		}
		req.RequestContext = ctx
	}

	return req, nil
}

// identifyWorkload extracts the requesting workload's identity.
// For now, uses a header-based approach. In production, this would use
// the WorkloadAuthenticator interface (SA token validation, SPIFFE, etc.).
func identifyWorkload(r *http.Request) string {
	// Check for an explicit workload identity header (used by ext auth adapter)
	if wl := r.Header.Get("X-Kontxt-Workload"); wl != "" {
		return wl
	}

	// Fall back to extracting from Authorization header (SA token subject)
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		// In a full implementation, we'd validate the SA token and extract the subject.
		// For the POC, we use the presence of the header as a placeholder.
		return "authenticated-workload"
	}

	return "unknown"
}

// writeError writes an OAuth 2.0 error response.
func writeError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(ErrorResponse{
		Error:            errCode,
		ErrorDescription: description,
	})
}

// isScopeSubset checks if requested scope is a subset of the existing scope.
// Both are space-delimited strings.
func isScopeSubset(requested, existing string) bool {
	existingScopes := make(map[string]bool)
	for _, s := range strings.Fields(existing) {
		existingScopes[s] = true
	}
	for _, s := range strings.Fields(requested) {
		if !existingScopes[s] {
			return false
		}
	}
	return true
}
