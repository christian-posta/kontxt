# AI-agent extension (draft-araut-oauth-transaction-tokens-for-agents-02)

This branch (`ceposta-agent-tx-draft`) extends kontxt to emit the additional
claims defined by
[draft-araut-oauth-transaction-tokens-for-agents-02](https://datatracker.ietf.org/doc/draft-araut-oauth-transaction-tokens-for-agents/)
in addition to the base
[draft-ietf-oauth-transaction-tokens-08](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
that kontxt already implements.

The patch is intentionally opt-in: when callers don't declare an agent
identity, kontxt continues to issue base-draft-only TxTokens, so existing
consumers don't change behavior.

## What's new on the wire

Two new claims plus a semantic change to `req_wl`.

### `act` (RFC 8693 actor)

Identifies the agent that obtained the original access token. Set at initial
issuance, **MUST NOT be modified** across replacements (draft §3.3.1).

```json
"act": {
  "sub": "spiffe://harness.local/orchestrator"
}
```

### `agentic_ctx` (multi-agent chain metadata)

```json
"agentic_ctx": {
  "current_actor": "spiffe://harness.local/analyst",
  "originator":    "spiffe://harness.local/orchestrator",
  "chain_metadata": {
    "hop_count": 2,
    "min_assurance_level": "low"
  },
  "posture":  { /* deployment-specific, §3.5.2 */ },
  "prov":     { /* deployment-specific, §3.5.2 */ },
  "identity": { /* deployment-specific, §3.5.2 */ },
  "risk":     { /* deployment-specific, §3.5.2 */ }
}
```

- `current_actor` — agent currently executing this hop. Updated at every
  replacement.
- `originator` — agent that initiated the chain. Immutable.
- `chain_metadata.hop_count` — starts at 1, +1 per replacement where the
  caller is an agent.
- `chain_metadata.min_assurance_level` — monotonic attenuation: at every
  replacement where both existing and new values are present, kontxt sets
  this to `min(existing, new)`. Ordering used internally: `low < medium <
  high`; unknown strings keep the previous value. (`minAssurance` in
  `pkg/tts/handler.go`.)
- `posture` / `prov` / `identity` / `risk` — free-form maps for
  deployment-specific signals (§3.5.2). Trust domains populate these via
  request `request_details` or out-of-band enrichment; kontxt doesn't
  prescribe their shape.

### `req_wl` — comma-separated chain

The base draft has `req_wl` as a single value, overwritten on each
replacement. The agents draft (§3.3.1) instead requires appending each
hop's requesting workload to a comma-separated chain:

```json
"req_wl": "spiffe://harness.local/orchestrator,spiffe://harness.local/analyst"
```

To keep base-draft consumers unaffected, kontxt only appends when the
inbound TxToken already carries `agentic_ctx`. Replacements of base-draft
tokens continue to overwrite `req_wl`.

## How to invoke

Callers signal "I'm an agent" by setting the existing `X-Kontxt-Workload`
header on the `POST /token_endpoint` request:

```http
POST /token_endpoint HTTP/1.1
Content-Type: application/x-www-form-urlencoded
X-Kontxt-Workload: spiffe://harness.local/orchestrator

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<keycloak access token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&requested_token_type=urn:ietf:params:oauth:token-type:txn_token
&scope=trade.stocks
&request_details=%7B%22action%22%3A%22BUY%22%7D
&min_assurance_level=high
```

When the header is present and carries a non-placeholder value (anything
other than `unknown` / `authenticated-workload`), kontxt populates `act` and
`agentic_ctx`. Without the header, base-draft behavior.

The optional `min_assurance_level` form parameter lets a caller assert an
assurance level for itself. On replacement, kontxt monotonically attenuates
this against the existing value.

## Replacement-flow rules (§3.3.1)

For a replacement where the inbound TxToken carries the agents extension:

| Field | Behavior on replacement |
| --- | --- |
| `sub`, `txn`, `aud`, `iss` | Unchanged |
| `act` | **MUST NOT modify** |
| `agentic_ctx.originator` | Preserved (immutable) |
| `agentic_ctx.current_actor` | Set to the new `X-Kontxt-Workload` value |
| `agentic_ctx.chain_metadata.hop_count` | += 1 |
| `agentic_ctx.chain_metadata.min_assurance_level` | `min(existing, new)` when both present; preserved otherwise |
| `agentic_ctx.posture` / `prov` / `identity` / `risk` | Preserved (§3.3.1 "MAY be updated according to trust domain policies"; kontxt currently preserves) |
| `scope` | Narrowed (`requested ⊆ existing`) |
| `req_wl` | Appended (`existing + "," + new`) |
| `tctx` / `rctx` | Preserved (immutable, base draft §3.3.1) |

## Backwards compatibility

- Tokens issued without `X-Kontxt-Workload` (or with placeholder values)
  emit the same JSON as the base draft today — no new keys, identical
  consumer behavior.
- Verifiers built against the base draft can still verify these tokens;
  unknown claims are ignored.
- Replacement of a base-draft-only TxToken stays base-draft-only — kontxt
  doesn't synthesize agents claims out of thin air.

See test coverage in `pkg/token/token_test.go` (`TestNewTxToken_AgentsExtension_*`)
and `pkg/tts/handler_test.go` (`TestHandler_AgentsExtension_*`).
