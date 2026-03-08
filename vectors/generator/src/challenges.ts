// challenges.ts — shared challenge/payload builder functions for verification vectors

import { ed25519 } from "@noble/curves/ed25519.js";
import canonicalize from "canonicalize";
import { base64url } from "./encoding.ts";
import { VALID_OPERATOR } from "./keys.ts";

// ── Constants ────────────────────────────────────────────────────────

export const TEST_NONCE =
  "a3f8b2c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1";
export const TEST_RESOURCE = "https://example.com/api/data";
export const TEST_EXPIRES = "2025-03-06T12:05:00Z";
export const TEST_CURRENT_TIME = "2025-03-06T11:56:00Z";
export const TEST_CONFIRMED_AT = "2025-03-06T11:55:00Z";
export const TEST_DOC_HASH =
  "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// ── Precondition templates ───────────────────────────────────────────

export const TOS_PRECONDITION = {
  id: "tos-v2-main",
  type: "tos",
  tosVersion: "2.1",
  documentUrl: "https://example.com/tos/v2.1",
  documentHash: TEST_DOC_HASH,
  allowedAttestationMethods: ["self", "vc"],
};

export const AGE_PRECONDITION = {
  id: "age-18-us",
  type: "age",
  minimumAge: 18,
  allowedAttestationMethods: ["self", "vc"],
  acceptedVcIssuers: ["did:web:age.yoti.com"],
};

export const IDENTITY_PRECONDITION = {
  id: "identity-operator",
  type: "identity",
  allowedAttestationMethods: ["self"],
};

// ── Builder functions ────────────────────────────────────────────────

/** Build a PreconditionChallenge with sensible defaults. */
export function buildChallenge(
  preconditions: Record<string, unknown>[],
  overrides?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    x428Version: 1,
    preconditions,
    resource: TEST_RESOURCE,
    challenge: TEST_NONCE,
    expiresAt: TEST_EXPIRES,
    attestationEndpoint: "https://example.com/.well-known/x428-attest",
    ...overrides,
  };
}

/**
 * JCS-canonicalize a payload (without signature field), sign with Ed25519,
 * and return the payload with the signature field added.
 */
export function signAndBuild(
  payloadWithoutSig: Record<string, unknown>,
  privateKey: Uint8Array = VALID_OPERATOR.privateKey,
): Record<string, unknown> {
  const canonical = canonicalize(payloadWithoutSig)!;
  const canonicalBytes = new TextEncoder().encode(canonical);
  const signatureBytes = ed25519.sign(canonicalBytes, privateKey);
  const signatureB64 = base64url(signatureBytes);
  return {
    ...payloadWithoutSig,
    signature: signatureB64,
  };
}

/**
 * Build and sign a full AttestationPayload.
 * `attestations` is the array of AttestationObjects.
 */
export function buildPayload(
  attestations: Record<string, unknown>[],
  overrides?: Record<string, unknown>,
  privateKey?: Uint8Array,
): Record<string, unknown> {
  const payloadWithoutSig: Record<string, unknown> = {
    x428Version: 1,
    challenge: TEST_NONCE,
    resource: TEST_RESOURCE,
    operatorId: VALID_OPERATOR.did,
    attestations,
    ...overrides,
  };
  return signAndBuild(payloadWithoutSig, privateKey);
}

/** Build a TOS self-attestation object. */
export function tosAttestation(
  overrides?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    preconditionId: TOS_PRECONDITION.id,
    type: "tos",
    method: "self",
    documentHash: TEST_DOC_HASH,
    confirmedAt: TEST_CONFIRMED_AT,
    ...overrides,
  };
}

/** Build an AGE self-attestation object. */
export function ageAttestation(
  overrides?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    preconditionId: AGE_PRECONDITION.id,
    type: "age",
    method: "self",
    minimumAge: 18,
    confirmedAt: TEST_CONFIRMED_AT,
    ...overrides,
  };
}

/** Build an IDENTITY self-attestation object. */
export function identityAttestation(
  overrides?: Record<string, unknown>,
): Record<string, unknown> {
  return {
    preconditionId: IDENTITY_PRECONDITION.id,
    type: "identity",
    method: "self",
    confirmedAt: TEST_CONFIRMED_AT,
    ...overrides,
  };
}
