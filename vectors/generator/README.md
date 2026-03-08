# x428 Conformance Test Vector Generator

Generates frozen JSON test vectors for the x428 Precondition Attestation Protocol.
Implementations load these files and assert against them — the vectors define the
protocol's acceptance criteria.

## Usage

```bash
npm install
npm run generate
```

Output goes to `../generated/`.

## Generated Files

| File | Category | Description |
|------|----------|-------------|
| `jcs.json` | JCS | RFC 8785 canonicalization of AttestationPayload objects |
| `signature.json` | Signature | Ed25519 signature verification |
| `verify-common.json` | Verify | Cross-type error codes (version, nonce, resource, etc.) |
| `verify-tos.json` | Verify | TOS-specific verification (self and VC) |
| `verify-age.json` | Verify | AGE-specific verification (self, VC, privacy) |
| `verify-identity.json` | Verify | IDENTITY-specific verification (self only in v0.1) |
| `verify-multi.json` | Verify | Multi-precondition challenges |
| `verify-sequence.json` | Verify | Stateful sequential tests (nonce replay) |
| `scope.json` | Scope | Token scope matching rules |
| `payload-routing.json` | Routing | Header vs body form size threshold |

## Test Material

The generator uses fixed Ed25519 keypairs (deterministic, test-only) defined in
`src/keys.ts`. All nonces and timestamps are hardcoded constants. Output is fully
deterministic — regeneration produces identical files.

## Do Not Edit Generated Files

Files in `../generated/` are produced by this generator. Edit the generator source
and regenerate instead.
