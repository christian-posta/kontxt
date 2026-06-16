// Package token provides types and utilities for creating and working with
// Transaction Tokens (TxTokens).
//
// Standards:
//   - draft-ietf-oauth-transaction-tokens-08 (base) — txn, tctx, rctx, req_wl
//   - draft-araut-oauth-transaction-tokens-for-agents-02 (extension) — `act`
//     claim per RFC 8693, `agentic_ctx` (current_actor / originator /
//     chain_metadata), and `req_wl` as a comma-separated chain across hops
//
// The agents-extension claims are populated whenever an Act value is provided
// at initial issuance and preserved/updated according to §3.3.1 across
// replacement exchanges. Tokens minted without Act stay base-draft-compliant.
package token

// RFC 8693 and TxToken constants.
const (
	// HeaderName is the HTTP header used to propagate TxTokens through call chains.
	HeaderName = "Txn-Token"

	// TypeHeader is the JWT typ header value for TxTokens.
	TypeHeader = "txntoken+jwt"

	// SigningAlgorithm is the default signing algorithm for TxTokens.
	SigningAlgorithm = "RS256"

	// GrantType is the OAuth 2.0 grant type for token exchange (RFC 8693).
	GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

	// RequestedTokenType is the requested token type for TxTokens.
	RequestedTokenType = "urn:ietf:params:oauth:token-type:txn_token"

	// SubjectTokenTypeAccessToken is the subject token type for OAuth access tokens.
	SubjectTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

	// SubjectTokenTypeIDToken is the subject token type for OIDC ID tokens.
	SubjectTokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"

	// SubjectTokenTypeTxnToken is the subject token type for TxToken replacement.
	SubjectTokenTypeTxnToken = "urn:ietf:params:oauth:token-type:txn_token"
)

// Claims represents the claims in a Transaction Token JWT.
type Claims struct {
	// Required claims per draft-ietf-oauth-transaction-tokens-08.

	// Issuer is the TTS issuer URI.
	Issuer string `json:"iss"`
	// IssuedAt is the time the token was issued (Unix timestamp).
	IssuedAt int64 `json:"iat"`
	// ExpiresAt is the expiration time (Unix timestamp).
	ExpiresAt int64 `json:"exp"`
	// Audience is the trust domain identifier.
	Audience string `json:"aud"`
	// TransactionID is a unique identifier for the transaction, preserved across replacements.
	TransactionID string `json:"txn"`
	// Subject is the principal (user or workload) from the subject token.
	Subject string `json:"sub"`
	// Scope is the authorized scope (space-delimited), must be ≤ subject token scope.
	Scope string `json:"scope"`
	// RequestingWorkload is the identity of the workload requesting the token.
	RequestingWorkload string `json:"req_wl"`

	// Optional claims.

	// TransactionContext contains immutable authorization details for the transaction.
	// Populated from request_details + TTS computation/enrichment.
	TransactionContext map[string]any `json:"tctx,omitempty"`
	// RequesterContext contains environmental metadata about how the request arrived.
	// Populated from request_context.
	RequesterContext map[string]any `json:"rctx,omitempty"`

	// Agents-extension claims
	// (draft-araut-oauth-transaction-tokens-for-agents-02).

	// Act is the RFC 8693 actor claim: the agent identity that obtained the
	// original access token. Set at initial issuance, MUST NOT change across
	// replacements (§3.3.1). Nil when issuing a base-draft-only TxToken.
	Act *ActClaim `json:"act,omitempty"`

	// AgenticContext carries multi-agent chain metadata: who is currently
	// executing the transaction, who initiated it, hop count, monotonic
	// min_assurance_level, etc. (§3.5). Nil when issuing a
	// base-draft-only TxToken.
	AgenticContext *AgenticContext `json:"agentic_ctx,omitempty"`
}

// ActClaim is the RFC 8693 `act` claim shape. The draft (§3.2.1, §3.3.1)
// describes it as immutable across replacements; only `sub` is required by
// kontxt, but additional fields are permitted by RFC 8693 and preserved as-is.
type ActClaim struct {
	Sub string `json:"sub"`
}

// AgenticContext is the `agentic_ctx` claim defined by
// draft-araut-oauth-transaction-tokens-for-agents-02 §3.5.
//
// Lifecycle (§3.3.1, §3.5.1):
//   - At initial issuance: CurrentActor = Originator = the requesting agent;
//     ChainMetadata.HopCount = 1.
//   - At each replacement where the caller is an agent: CurrentActor is
//     updated to the new agent; Originator is preserved; HopCount += 1;
//     MinAssuranceLevel (if used) is recomputed as min(existing, new) —
//     monotonic attenuation (§4.2).
type AgenticContext struct {
	// CurrentActor is the agent currently executing the transaction.
	// Updated at every replacement.
	CurrentActor string `json:"current_actor"`

	// Originator is the agent that initiated the transaction chain.
	// Immutable across replacements.
	Originator string `json:"originator"`

	// ChainMetadata tracks chain progression across hops.
	ChainMetadata ChainMetadata `json:"chain_metadata"`

	// Posture, Provenance, Identity, Risk: deployment-specific informative
	// fields per §3.5.2. Modeled as a free-form map so trust domains can
	// populate them without kontxt's types having to enumerate every shape.
	// Each, when nil, is omitted from the serialized claim.
	Posture    map[string]any `json:"posture,omitempty"`
	Provenance map[string]any `json:"prov,omitempty"`
	Identity   map[string]any `json:"identity,omitempty"`
	Risk       map[string]any `json:"risk,omitempty"`
}

// ChainMetadata is the `agentic_ctx.chain_metadata` sub-claim (§3.5.1).
type ChainMetadata struct {
	// HopCount is set to 1 at initial issuance and incremented at each
	// replacement where the caller is identified as an agent.
	HopCount int `json:"hop_count"`

	// MinAssuranceLevel is the monotonic-min across all agents in the chain.
	// Empty when assurance-level tracking isn't in use.
	MinAssuranceLevel string `json:"min_assurance_level,omitempty"`
}
