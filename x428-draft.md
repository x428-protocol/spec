# x428 Precondition Attestation Protocol

**Full name:** x428 Precondition Attestation Protocol  
**Short name:** x428  
**Version:** 0.1-draft  
**Status:** Experimental  
**Repository:** https://github.com/x428-protocol/spec
**Website:** https://x428.org
**License:** This specification is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

> **Experimental notice:** x428 is an early-stage open protocol. The `X-428-*` headers used here are non-standard and are named with the `X-` prefix to reflect that status. If this protocol advances through a standardization process, header names and field names may change. Do not treat v0.1 implementations as stable across versions.

---

## Abstract

x428 (the x428 Precondition Attestation Protocol) is an open protocol for machine-readable precondition attestation in HTTP and agentic contexts (MCP, A2A). It extends the semantics of HTTP 428 ("Precondition Required") to allow servers to require verifiable attestations from clients before granting resource access. The client — typically an AI agent — presents a signed attestation confirming a precondition has been met: a self-attestation recording the operator's acknowledgment, or an external verifiable credential.

x428 creates a cryptographically attributable record that an operator's agent acknowledged a precondition. It does not verify that preconditions are true. Self-attestation establishes operator acknowledgment, not verified fact; VC-backed attestation delegates trust to an accepted issuer. Relying parties requiring verified identity or age MUST require VC-backed attestation, not self-attestation alone.

This document defines v0.1, which specifies three precondition types: **TOS** (Terms of Service), **AGE** (Age Attestation), and **IDENTITY** (Identity Validation). The IDENTITY type defines self-attestation only in this version; VC-backed and government-attested tiers are structurally reserved pending identity provider engagement.

The wire protocol version (`x428Version`) and document versions (e.g., `tosVersion`) are separate concepts. `x428Version` identifies the base wire protocol revision; document version fields identify the content being attested to.

---

## 1. Motivation

Agents acting on behalf of human operators routinely access services with legal prerequisites: terms of service acceptance, age-gated content, jurisdictional restrictions. No standard mechanism exists for agents to attest that these prerequisites have been met, leaving service operators without a defensible record of compliance.

x428 defines a minimal challenge-response handshake. The server issues a precondition challenge; the client responds with a signed attestation. The resulting record gives the service operator a dated, cryptographically attributable claim suitable for legal reliance — equivalent to clickwrap acceptance for humans.

x428 does not attempt to cryptographically prove human involvement. It establishes attributable operator acknowledgment: the agent acting on behalf of an identified operator has affirmed the precondition, and the operator is responsible for their agent's actions. This is legally sufficient for constructive notice under established clickwrap doctrine.

---

## 2. Terminology

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY are used per [RFC2119].

- **Server:** A service protecting a resource behind an x428 precondition.
- **Client:** An agent or application requesting access to a protected resource.
- **Operator:** The human or organization responsible for the client agent.
- **Precondition Type:** A named category of prerequisite (e.g., `tos`, `age`, `identity`).
- **Precondition ID:** A server-assigned stable identifier for a specific precondition instance within a challenge.
- **Attestation:** A signed claim asserting a precondition has been met, bound to a specific precondition ID.
- **Attestation Token:** A time-bounded opaque token issued by the server upon successful attestation, granting access within a declared scope.
- **VC:** Verifiable Credential per W3C VC Data Model 2.0.
- **DID:** Decentralized Identifier per W3C DID Core.
- **Identity Provider:** A third-party service that issues identity VCs (e.g., ID.me, Yoti, Login.gov). Server operators define their own accepted provider lists; no global registry is defined by this spec.
- **Wire version:** The value of `x428Version`, identifying the base protocol revision.
- **Document version:** A version string within a precondition object identifying the specific content being attested to (e.g., which revision of a Terms of Service document).

---

## 3. Protocol Overview

x428 follows a challenge-response pattern:

1. Client requests a protected resource.
2. Server responds with HTTP 428 and an `X-428-Required` header containing the challenge.
3. Client constructs an attestation satisfying each precondition in the challenge.
4. If the `AttestationPayload` serializes to 8 KB or less, client retries the original request with an `X-428-Attestation` header. If it exceeds 8 KB, client POSTs the payload to the `attestationEndpoint` declared in the challenge instead.
5. Server validates the attestation and issues an `X-428-Token` for subsequent requests within the token scope.

```
Client                            Server
  |                                 |
  |-- GET /resource --------------->|
  |                                 |
  |<-- 428 + X-428-Required --------|
  |                                 |
  | [construct attestation]         |
  |                                 |
  |-- GET /resource                 |
  |   + X-428-Attestation --------->|   (if payload <= 8 KB)
  |                                 |
  |   -- or --                      |
  |                                 |
  |-- POST attestationEndpoint ---->|   (if payload > 8 KB)
  |<-- 200 + X-428-Token -----------|
  |                                 |
  |-- GET /resource                 |
  |   + X-428-Token --------------->|
  |<-- 200 -------------------------|
```

In MCP contexts, the challenge is delivered during capability negotiation and the attestation via a tool call. In A2A contexts, the challenge is declared in the AgentCard extensions and the attestation submitted as a structured message part. See Section 7.

---

## 4. Cryptography Profile

This section is normative. Implementations MUST support the mandatory profiles. Support for other algorithms is permitted if declared in the operator's DID document.

### 4.1 Canonicalization

`AttestationPayload` objects MUST be canonicalized using JSON Canonicalization Scheme (JCS, RFC 8785) before signing. JCS produces a deterministic UTF-8 byte sequence by recursively sorting object keys and eliminating insignificant whitespace.

The `signature` field MUST be excluded from the object before canonicalization. The canonical form is computed over all other fields.

### 4.2 Mandatory-to-Implement Signature Algorithm

Implementations MUST support **Ed25519** (EdDSA over Curve25519) with the key expressed as a `JsonWebKey` in the operator's DID document under the `assertionMethod` verification relationship.

The signature value is the raw 64-byte Ed25519 signature over the JCS-canonical byte sequence, encoded as base64url with no padding.

Other signature algorithms (e.g., ES256K, RS256) MAY be used if the operator's DID document declares a key with a supported algorithm and the server implementation supports it. Servers MUST NOT reject a valid Ed25519 signature in favor of a preferred alternative.

### 4.3 DID Methods (v0.1 scope)

Implementations MUST support `did:web` for production use. Implementations MUST support `did:key` for development and testing use. Other DID methods are out of scope for v0.1; servers MAY support them but are not required to.

`did:web` anchors operator identity to a domain the operator controls. An operator at `api.example.com` uses `did:web:api.example.com`, resolving to `https://api.example.com/.well-known/did.json`.

`did:key` encodes the key material directly in the DID string and requires no network resolution. It is suitable for development and single-use scenarios but provides no domain-level identity binding.

### 4.4 VC Proof Profile (v0.1 scope)

VC attestations MUST use one of the following proof types:

- `DataIntegrityProof` with `cryptosuite: "eddsa-rdfc-2022"` (RECOMMENDED)
- `Ed25519Signature2020`

The proof MUST use the `assertionMethod` verification relationship. VCs using other proof types are out of scope for v0.1 and MUST be rejected with `vc_verification_failed`.

---

## 5. Data Structures

All structures are JSON. Headers carry base64url-encoded JSON (no padding).

### 5.1 PreconditionChallenge

Delivered in the `X-428-Required` response header, or as the body of a GET response from `challengeEndpoint`.

```json
{
  "x428Version": 1,
  "preconditions": [],
  "resource": "https://example.com/api/resource",
  "challenge": "a3f8...hex-encoded-random-nonce-min-32-bytes",
  "expiresAt": "2025-03-06T12:00:00Z",
  "attestationEndpoint": "https://example.com/.well-known/x428-attest"
}
```

| Field | Required | Description |
|---|---|---|
| `x428Version` | REQUIRED | Wire protocol version. MUST be `1` for this spec. |
| `preconditions` | REQUIRED | Array of one or more PreconditionObjects. MUST contain at least one entry. |
| `resource` | REQUIRED | Absolute URI of the protected resource. Used as the base for scope matching (see Section 6.4). |
| `challenge` | REQUIRED | Cryptographically random nonce, lowercase hex-encoded, minimum 32 bytes (64 hex characters). |
| `expiresAt` | REQUIRED | ISO 8601 datetime in UTC. Servers MUST NOT accept attestations after this time. |
| `attestationEndpoint` | OPTIONAL | Absolute URI. If present, clients with payloads exceeding 8 KB MUST POST the `AttestationPayload` here rather than sending it in a header. |

The challenge is bound to the `resource` URI, the `expiresAt` time, the nonce, and the set of precondition IDs. Attestations referencing a different resource or a different set of precondition IDs MUST be rejected.

---

### 5.2 PreconditionObject — TOS

```json
{
  "id": "tos-v2-main",
  "type": "tos",
  "tosVersion": "2.1",
  "documentUrl": "https://example.com/tos/v2.1",
  "documentHash": "sha256-e3b0c44298fc1c149afb...",
  "allowedAttestationMethods": ["self", "vc"],
  "uiHint": "Please review and accept our Terms of Service."
}
```

| Field | Required | Description |
|---|---|---|
| `id` | REQUIRED | Server-assigned stable identifier for this precondition instance. Opaque string; MUST be unique within the challenge. |
| `type` | REQUIRED | MUST be `"tos"`. |
| `tosVersion` | REQUIRED | Operator-defined version string identifying the specific ToS document revision being attested to. Distinct from `x428Version`. |
| `documentUrl` | REQUIRED | Canonical URL of the Terms of Service document. |
| `documentHash` | REQUIRED | SHA-256 hash of the document content at `documentUrl`, prefixed `sha256-`, lowercase hex. |
| `allowedAttestationMethods` | REQUIRED | Array containing `"self"`, `"vc"`, or both. |
| `uiHint` | OPTIONAL | Human-readable string for display in UI contexts. |

---

### 5.3 PreconditionObject — AGE

```json
{
  "id": "age-18-us",
  "type": "age",
  "minimumAge": 18,
  "allowedAttestationMethods": ["self", "vc"],
  "acceptedVcIssuers": [
    "did:web:age.yoti.com",
    "did:web:truage.org"
  ],
  "uiHint": "You must confirm you are 18 or older to continue."
}
```

| Field | Required | Description |
|---|---|---|
| `id` | REQUIRED | Server-assigned stable identifier for this precondition instance. |
| `type` | REQUIRED | MUST be `"age"`. |
| `minimumAge` | REQUIRED | Positive integer. Minimum age in whole years required. |
| `allowedAttestationMethods` | REQUIRED | Array containing `"self"`, `"vc"`, or both. |
| `acceptedVcIssuers` | CONDITIONAL | REQUIRED if `"vc"` is in `allowedAttestationMethods`. Array of DID URIs of accepted VC issuers. MUST NOT be empty if present. |
| `uiHint` | OPTIONAL | Human-readable string for display in UI contexts. |

---

### 5.4 PreconditionObject — IDENTITY

> **Status (v0.1):** Self-attestation only. `"vc"` and `"gov"` method strings are reserved; implementations MUST return `method_not_accepted` if either is specified in `allowedAttestationMethods` or presented in an attestation. Full VC and government-attested tiers are deferred pending identity provider engagement.

```json
{
  "id": "identity-operator",
  "type": "identity",
  "allowedAttestationMethods": ["self"],
  "uiHint": "Please confirm your identity to continue."
}
```

| Field | Required | Description |
|---|---|---|
| `id` | REQUIRED | Server-assigned stable identifier for this precondition instance. |
| `type` | REQUIRED | MUST be `"identity"`. |
| `allowedAttestationMethods` | REQUIRED | Array of permitted methods. In v0.1, MUST contain only `"self"`. `"vc"` and `"gov"` are reserved type strings for future tiers. |
| `acceptedVcIssuers` | RESERVED | MUST NOT be present in v0.1. Reserved for future VC tier use. |
| `uiHint` | OPTIONAL | Human-readable string for display in UI contexts. |

**Identity attestation tiers:**

- **Tier 1 — Self-declaration (`"self"`):** Operator attests via their DID-anchored signature that they acknowledge the identity precondition. Establishes operator attribution only; does not constitute identity evidence. Defined and implemented in v0.1. See Section 9.4 for the normative semantics of self-attested identity.
- **Tier 2 — Validated identity (`"vc"`):** VC from an operator-approved third-party identity provider. Reserved; full definition deferred.
- **Tier 3 — Government attestation (`"gov"`):** VC from a government-issued identity system (e.g., Login.gov, eIDAS 2.0 wallet). Reserved; full definition deferred.

---

### 5.5 AttestationPayload

Delivered in the `X-428-Attestation` request header if the serialized payload is 8 KB or less. If the serialized payload exceeds 8 KB, delivered as the body of a POST to `attestationEndpoint` with `Content-Type: application/x428-attestation+json`.

```json
{
  "x428Version": 1,
  "challenge": "a3f8...hex-encoded-nonce-from-challenge",
  "resource": "https://example.com/api/resource",
  "operatorId": "did:web:operator.example.com",
  "attestations": [],
  "signature": "base64url-encoded-ed25519-signature"
}
```

| Field | Required | Description |
|---|---|---|
| `x428Version` | REQUIRED | MUST exactly match the challenge's `x428Version`. |
| `challenge` | REQUIRED | MUST exactly match the challenge nonce. |
| `resource` | REQUIRED | MUST exactly match the challenge's `resource` URI. |
| `operatorId` | REQUIRED | Resolvable DID URI identifying the operator. MUST be a `did:web` or `did:key` URI in v0.1. |
| `attestations` | REQUIRED | Array of AttestationObjects. MUST contain exactly one AttestationObject per precondition in the challenge, identified by `preconditionId`. |
| `signature` | REQUIRED | Base64url-encoded Ed25519 signature (no padding) over the JCS-canonical form of this object with the `signature` field excluded. The signing key MUST be declared under the `assertionMethod` relationship in the operator's DID document. |

The `attestations` array MUST account for every precondition `id` in the challenge. If any required precondition has no matching attestation, the server MUST return `missing_attestation`.

---

### 5.6 AttestationObject — Self-attested

Each AttestationObject references the precondition it satisfies by `preconditionId`.

**TOS self-attestation:**
```json
{
  "preconditionId": "tos-v2-main",
  "type": "tos",
  "method": "self",
  "documentHash": "sha256-e3b0c44298fc1c149afb...",
  "confirmedAt": "2025-03-06T11:55:00Z"
}
```

**AGE self-attestation:**
```json
{
  "preconditionId": "age-18-us",
  "type": "age",
  "method": "self",
  "minimumAge": 18,
  "confirmedAt": "2025-03-06T11:55:00Z"
}
```

**IDENTITY self-attestation:**
```json
{
  "preconditionId": "identity-operator",
  "type": "identity",
  "method": "self",
  "confirmedAt": "2025-03-06T11:55:00Z"
}
```

| Field | Required | Description |
|---|---|---|
| `preconditionId` | REQUIRED | MUST match the `id` of a PreconditionObject in the challenge. |
| `type` | REQUIRED | MUST match the `type` of the referenced PreconditionObject. |
| `method` | REQUIRED | MUST be `"self"`. |
| `documentHash` | CONDITIONAL | TOS only. REQUIRED. MUST exactly match the `documentHash` in the referenced PreconditionObject. |
| `minimumAge` | CONDITIONAL | AGE only. REQUIRED. MUST exactly match `minimumAge` in the referenced PreconditionObject. |
| `confirmedAt` | REQUIRED | ISO 8601 datetime in UTC. MUST NOT be earlier than the time the agent processed the challenge. MUST NOT be later than `expiresAt`. |

---

### 5.7 AttestationObject — VC-attested

```json
{
  "preconditionId": "tos-v2-main",
  "type": "tos",
  "method": "vc",
  "vc": {}
}
```

```json
{
  "preconditionId": "age-18-us",
  "type": "age",
  "method": "vc",
  "vc": {}
}
```

| Field | Required | Description |
|---|---|---|
| `preconditionId` | REQUIRED | MUST match the `id` of a PreconditionObject in the challenge. |
| `type` | REQUIRED | MUST match the `type` of the referenced PreconditionObject. |
| `method` | REQUIRED | MUST be `"vc"`. |
| `vc` | REQUIRED | W3C VC Data Model 2.0 object. MUST use a proof type from the v0.1 VC proof profile (Section 4.4). |

For TOS: the VC MUST contain a claim referencing the `documentHash` of the accepted ToS. The VC issuer DID MUST appear in the precondition's `acceptedVcIssuers`. For AGE: the VC MUST assert a threshold claim that the subject meets or exceeds `minimumAge`. The VC MUST NOT contain the subject's birthdate or exact age. The VC issuer DID MUST appear in `acceptedVcIssuers`.

---

### 5.8 AttestationToken

Returned in the `X-428-Token` response header on success, or as the `token` field in the JSON body of a successful POST to `attestationEndpoint`.

```json
{
  "token": "opaque-token-string",
  "expiresAt": "2025-03-07T11:55:00Z",
  "scope": "https://example.com/api/resource"
}
```

| Field | Required | Description |
|---|---|---|
| `token` | REQUIRED | Opaque string. Server-defined format; clients MUST treat it as opaque. |
| `expiresAt` | REQUIRED | ISO 8601 datetime in UTC. Token MUST NOT be accepted after this time. |
| `scope` | REQUIRED | Absolute URI defining the resource scope covered by this token. See Section 6.4. |

---

## 6. HTTP Transport

### 6.1 Challenge Response

```http
HTTP/1.1 428 Precondition Required
Content-Type: application/json
X-428-Required: <base64url PreconditionChallenge, no padding>
```

The `X-428-Required` header MUST be present. The body MAY contain a human-readable explanation. The challenge MUST NOT be reused across requests; servers MUST generate a fresh nonce per challenge.

### 6.2 Attestation Request (header form)

Used when the serialized `AttestationPayload` is 8 KB or less.

```http
GET /resource HTTP/1.1
Host: example.com
X-428-Attestation: <base64url AttestationPayload, no padding>
```

### 6.3 Attestation Request (body form)

Used when the serialized `AttestationPayload` exceeds 8 KB. The challenge MUST have declared `attestationEndpoint`.

```http
POST /.well-known/x428-attest HTTP/1.1
Host: example.com
Content-Type: application/x428-attestation+json

<AttestationPayload JSON>
```

On success the server responds with HTTP 200 and a JSON body containing the `AttestationToken`. The client then presents the token on the original request.

### 6.4 Scope and Token Matching

The token `scope` is an absolute URI. Scope matching rules:

- **Exact match:** The requested resource URI is identical to `scope`. Token is valid.
- **Prefix wildcard:** `scope` ends with `/*`. The requested URI matches if it begins with `scope` with `*` replaced by the empty string, and the remaining path segment contains no `/` characters. For example, scope `https://example.com/api/*` covers `https://example.com/api/data` and `https://example.com/api/users` but not `https://example.com/api/v2/data`.
- **No other matching rules apply.** Servers MUST NOT accept tokens for resources that do not match by exact match or prefix wildcard.

Clients MUST present `X-428-Token: <base64url AttestationToken, no padding>` on subsequent requests within the token scope.

### 6.5 Success Response

```http
HTTP/1.1 200 OK
X-428-Token: <base64url AttestationToken, no padding>
```

The `X-428-Token` header MUST be present on the first successful response following header-form attestation.

### 6.6 Error Responses

On invalid attestation, the server MUST return HTTP 428 with `Content-Type: application/json` and a body of:

```json
{
  "error": "<error-code>",
  "detail": "Human-readable explanation."
}
```

| Error Code | Meaning |
|---|---|
| `unsupported_version` | `x428Version` in the payload is not supported by this server. |
| `unsupported_type` | A PreconditionObject `type` is not recognized or not supported by this server. |
| `malformed_payload` | Payload is not valid JSON or is missing required fields. |
| `challenge_expired` | Challenge nonce has passed `expiresAt`. |
| `challenge_mismatch` | Challenge nonce in the payload does not match the issued nonce. |
| `resource_mismatch` | `resource` in the payload does not match the challenged resource URI. |
| `nonce_replayed` | This nonce has already been accepted. |
| `invalid_signature` | Signature failed Ed25519 verification against the operator DID document. |
| `unresolvable_operator` | `operatorId` DID could not be resolved. |
| `missing_attestation` | A required precondition has no corresponding AttestationObject in `attestations`. |
| `document_hash_mismatch` | TOS: `documentHash` in the attestation does not match the precondition. |
| `vc_issuer_not_accepted` | VC issuer DID not in the precondition's `acceptedVcIssuers`. |
| `vc_verification_failed` | VC proof verification failed, or VC uses an unsupported proof type. |
| `method_not_accepted` | Attestation method not in `allowedAttestationMethods`, or a reserved method was presented. |
| `token_expired` | Previously issued token has passed `expiresAt`. |
| `token_scope_mismatch` | Token presented for a resource outside its declared scope. |

---

## 7. Operator Identity

Clients MUST identify the operator in `operatorId` using a `did:web` or `did:key` DID URI (v0.1 scope; see Section 4.3).

The `signature` in `AttestationPayload` MUST be verifiable against a key declared under the `assertionMethod` verification relationship in the operator's DID document. Servers MUST resolve the DID and verify the signature before accepting any attestation. Servers MAY cache resolved DID documents per the cache-control directives of the resolution response, but MUST NOT cache beyond 24 hours.

---

## 8. Agentic Transport Bindings

### 8.1 MCP

Servers supporting x428 MUST declare the `x428` capability during initialization:

```json
{
  "capabilities": {
    "x428": {
      "version": 1,
      "preconditionTypes": ["tos", "age", "identity"]
    }
  }
}
```

The server MAY send an `x428/challenge` notification before registering tools or resources. The client responds with an `x428/attest` tool call:

```json
{
  "name": "x428/attest",
  "arguments": {
    "attestation": "<base64url AttestationPayload, no padding>"
  }
}
```

On success the server proceeds with normal capability registration. On failure it returns a tool error with an x428 error code.

If the client advertises `elicitation` support, the server SHOULD issue an elicitation request presenting the precondition content before accepting a self-attestation. The user's confirmation time SHOULD be used as `confirmedAt`.

### 8.2 A2A

Servers supporting x428 declare it in their AgentCard:

```json
{
  "extensions": {
    "x428": {
      "version": 1,
      "preconditionTypes": ["tos", "age", "identity"],
      "challengeEndpoint": "https://example.com/.well-known/x428-challenge"
    }
  }
}
```

The client fetches a challenge from `challengeEndpoint` via GET and submits the attestation as the first message part of type `application/x428-attestation+json` before any task messages.

---

## 9. Security Considerations

### 9.1 Replay Attacks

Challenge nonces MUST be cryptographically random and unique per issuance (minimum 32 bytes). Servers MUST maintain a nonce store and reject any attestation whose nonce has been previously accepted. Nonces are invalidated at `expiresAt` and MAY be pruned from the store after that time.

### 9.2 Operator Attribution

DID resolution is the trust anchor. Servers MUST NOT accept attestations from unresolvable DIDs. The `assertionMethod` verification relationship MUST be used; keys declared only under other relationships (e.g., `authentication`) MUST NOT be accepted for signing attestations.

### 9.3 Token Scope and Lifetime

Tokens MUST be scoped per Section 6.4. Servers MUST NOT honor tokens for resources outside the matched scope. Servers SHOULD NOT issue tokens with a TTL exceeding 24 hours; short-lived tokens limit exposure from operator key compromise.

### 9.4 Self-Attested Identity

A self-attested IDENTITY attestation asserts only that the operator's agent acknowledged the identity precondition; it does not constitute evidence of identity. Relying parties MUST NOT treat a self-attested IDENTITY attestation as verified identity. The value of self-attested IDENTITY is operator attribution via the DID signature chain, not identity verification.

### 9.5 VC Trust

Server operators define their own trusted issuer lists per precondition. No global registry is defined by this spec. Operators are responsible for the trustworthiness of issuers they accept.

### 9.6 Challenge Binding

A challenge is bound to a specific `resource` URI, `expiresAt` time, nonce, and set of precondition IDs. An attestation MUST reference the same `resource` URI and the same nonce as the challenge. Servers MUST verify both. This prevents an attestation for one resource from being replayed against a challenge for a different resource.

---

## 10. Privacy Considerations

AGE VC attestations MUST use threshold claims only and MUST NOT transmit birthdates or exact ages. Servers MUST NOT require more precision than the threshold specified in `minimumAge`.

Operator DIDs are persistent identifiers. Operators with cross-service correlation concerns MAY use pairwise DIDs per service. `did:key` DIDs derived from per-service keypairs provide pairwise isolation by construction.

---

## 11. Extensibility

### 11.1 Wire Protocol Versioning

The `x428Version` field allows future wire protocol versions to evolve without breaking existing implementations. Servers and clients receiving an unknown `x428Version` MUST return or signal `unsupported_version`. Changes to base protocol behavior (challenge structure, attestation binding, transport rules, error codes) require a new `x428Version`. Adding a new precondition type does not.

### 11.2 Defining New Precondition Types

Additional precondition types MAY be defined without incrementing `x428Version`. Each new type is defined in a companion document — either an official x428-protocol companion spec or a third-party extension. Type strings MUST be lowercase alphanumeric; hyphens are permitted. Type strings MUST NOT conflict with types defined in this specification or any registered companion document.

Implementations encountering an unknown `type` in a PreconditionObject MUST return `unsupported_type`. Servers MUST NOT issue challenges containing precondition types they do not intend to validate.

### 11.3 Companion Document Requirements

A companion document defining a new precondition type MUST specify all of the following. Documents that omit any item are incomplete and MUST NOT claim x428 compatibility.

**Type identifier.** The `type` string value, which MUST be unique. The document MUST state whether the type is experimental, stable, or deprecated.

**PreconditionObject schema.** All fields the server includes in the challenge for this type: field names, types, whether each is REQUIRED, CONDITIONAL, or OPTIONAL, and normative semantics. MUST specify which fields are carried forward into the AttestationObject for verification.

**AttestationObject schema — self-attested.** If the type supports `"self"` as an attestation method: the full AttestationObject field set, what each field asserts, and what the server MUST verify. If self-attestation is not permitted for this type, the document MUST state so explicitly and MUST specify what error servers return if `"self"` is presented.

**AttestationObject schema — VC-attested.** If the type supports `"vc"` as an attestation method: required claims in the VC, accepted proof types, issuer trust requirements, and any claim constraints (e.g., the AGE type's prohibition on exact age disclosure). If VC attestation is not defined for this type, the document MUST state so and reserve the method string for future use or prohibit it.

**Verification procedure.** A normative, ordered sequence of steps the server MUST execute to validate an AttestationObject of this type. MUST specify which error code to return at each failure point, using error codes from Section 6.6 where applicable or defining new type-specific error codes if necessary.

**Error codes.** Any error codes specific to this type, with the same format as Section 6.6: code string (lowercase with underscores), HTTP status, description, and which verification step produces them.

**Security considerations.** Any attack surface, trust assumptions, or implementation pitfalls specific to this type beyond those covered in Section 9 of this specification.

**Relationship to existing types.** Whether this type is intended to be combined with other types in a single challenge, and any ordering or dependency constraints if so.

### 11.4 Type Registry

There is no formal registry for x428 precondition types in v0.1. The x428-protocol GitHub organization serves as the de facto registry: official companion specs are published there, and third-party extensions are encouraged to open an issue for tracking before publication to avoid type string collisions. A formal registry process may be established if x428 advances through a standardization body.

---

## 12. Relation to Other Protocols

**x402:** x428 is a companion to x402. Servers requiring both MUST NOT issue an x402 challenge before all required x428 preconditions are satisfied. x428 establishes the terms under which any subsequent payment contract is formed; x402 presupposes that contract. Both headers MAY appear on the same response only if x428 preconditions are already satisfied at the time x402 is issued.

**MCP-I (Model Context Protocol, Identity):** MCP-I, developed by Vouched and donated to the Decentralized Identity Foundation under the Trusted AI Agents Working Group, addresses agent delegation and authorization: establishing who authorized an agent, what they are permitted to do, and providing revocation and audit trails across a principal chain (human → agent → action). x428 addresses a distinct and complementary problem: precondition attestation, establishing that an operator has acknowledged required terms, age requirements, or identity preconditions before resource access is granted.

These protocols operate at different layers and are designed to coexist. MCP-I answers "is this agent authorized to act on behalf of this principal?"; x428 answers "has the operator satisfied the preconditions for accessing this resource?" A service requiring both would use MCP-I to verify delegation and x428 to verify precondition acknowledgment, in that order.

Both protocols share the same cryptographic substrate: W3C DIDs and VCs. An operator with an existing DID document established for MCP-I Level 2 or higher MAY reuse that DID and key material as the `operatorId` in x428 attestations, provided the relevant key is declared under `assertionMethod`. Implementations SHOULD document this reuse path to avoid operators creating redundant DID documents.

x428 is a natural candidate for submission to DIF's Trusted AI Agents Working Group alongside MCP-I, as precondition attestation is directly in scope for that working group's charter.

**HAP (draft-dhir-http-agent-profile):** HAP provides agent authentication and profile. x428 operates above HAP, using HAP-established agent identity as the basis for operator attribution where available.

**W3C Verifiable Credentials 2.0:** VC attestations MUST conform to the W3C VC Data Model 2.0 and use the proof types specified in Section 4.4.

---

## Appendix A: Minimal Implementation Checklist

**Server MUST:**
- Return 428 with `X-428-Required` for unattested requests
- Generate a cryptographically random unique nonce per challenge (min 32 bytes)
- Assign a stable `id` to each PreconditionObject in the challenge
- Verify `x428Version`, `challenge`, and `resource` in the attestation response
- Return `unsupported_type` for unrecognized precondition type strings (see Section 11.2)
- Reject nonce replays via a nonce store
- Resolve `operatorId` DID and verify Ed25519 signature over JCS-canonical payload
- Verify each AttestationObject references a valid `preconditionId` from the challenge
- Return `missing_attestation` if any required precondition lacks an attestation
- Issue `X-428-Token` on valid attestation
- Enforce scope matching rules from Section 6.4
- Validate token expiry on subsequent requests

**Client MUST:**
- Detect 428 with `X-428-Required` and parse the challenge
- Construct an AttestationObject for each `id` in the challenge's `preconditions`
- Canonicalize payload via JCS and sign with Ed25519 operator key
- Use header form if payload ≤ 8 KB; use body form via `attestationEndpoint` if > 8 KB
- Cache and present `X-428-Token` on subsequent requests within the token scope

---

## Appendix B: Example Flow (TOS + AGE, self-attested)

```http
GET /api/data HTTP/1.1
Host: api.example.com

HTTP/1.1 428 Precondition Required
X-428-Required: eyJ4NDI4VmVyc2lvbiI6MSwicHJlY29uZGl0aW9ucyI6W...

GET /api/data HTTP/1.1
Host: api.example.com
X-428-Attestation: eyJ4NDI4VmVyc2lvbiI6MSwib3BlcmF0b3JJZCI6ImRpZDp3...

HTTP/1.1 200 OK
X-428-Token: eyJ0b2tlbiI6Im9wYXF1ZS10b2tlbi1zdHJpbmciLCJleH...
Content-Type: application/json
```

Decoded challenge:
```json
{
  "x428Version": 1,
  "preconditions": [
    {
      "id": "tos-v2-main",
      "type": "tos",
      "tosVersion": "2.1",
      "documentUrl": "https://api.example.com/tos/v2.1",
      "documentHash": "sha256-e3b0c44298fc1c149afb...",
      "allowedAttestationMethods": ["self"]
    },
    {
      "id": "age-18-us",
      "type": "age",
      "minimumAge": 18,
      "allowedAttestationMethods": ["self"]
    }
  ],
  "resource": "https://api.example.com/api/data",
  "challenge": "a3f8b2c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1",
  "expiresAt": "2025-03-06T12:05:00Z"
}
```

Decoded attestation payload (before signing):
```json
{
  "x428Version": 1,
  "challenge": "a3f8b2c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1",
  "resource": "https://api.example.com/api/data",
  "operatorId": "did:web:operator.example.com",
  "attestations": [
    {
      "preconditionId": "tos-v2-main",
      "type": "tos",
      "method": "self",
      "documentHash": "sha256-e3b0c44298fc1c149afb...",
      "confirmedAt": "2025-03-06T11:55:00Z"
    },
    {
      "preconditionId": "age-18-us",
      "type": "age",
      "method": "self",
      "minimumAge": 18,
      "confirmedAt": "2025-03-06T11:55:00Z"
    }
  ]
}
```

