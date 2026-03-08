// signature.ts — Ed25519 signature verification test vectors

import { ed25519 } from "@noble/curves/ed25519.js";
import canonicalize from "canonicalize";
import { base64url } from "./encoding.ts";
import { VALID_OPERATOR, WRONG_KEY } from "./keys.ts";

const CHALLENGE_NONCE =
  "a3f8b2c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1";
const RESOURCE = "https://example.com/api/data";
const DOCUMENT_HASH =
  "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

interface SignatureVector {
  description: string;
  category: string;
  input: {
    payload: Record<string, unknown>;
    publicKeyJwk: { kty: string; crv: string; x: string };
  };
  expected: { valid: boolean };
}

export function generateSignatureVectors(): SignatureVector[] {
  // Build the payload WITHOUT signature field
  const payloadWithoutSig: Record<string, unknown> = {
    x428Version: 1,
    challenge: CHALLENGE_NONCE,
    resource: RESOURCE,
    operatorId: VALID_OPERATOR.did,
    attestations: [
      {
        preconditionId: "pc-tos-1",
        method: "self",
        accepted: true,
        documentHash: DOCUMENT_HASH,
      },
    ],
  };

  // JCS-canonicalize and sign
  const canonical = canonicalize(payloadWithoutSig)!;
  const canonicalBytes = new TextEncoder().encode(canonical);
  const signatureBytes = ed25519.sign(canonicalBytes, VALID_OPERATOR.privateKey);
  const signatureB64 = base64url(signatureBytes);

  // Full payload with signature
  const validPayload: Record<string, unknown> = {
    ...payloadWithoutSig,
    signature: signatureB64,
  };

  // Vector 1: Valid signature
  const vector1: SignatureVector = {
    description: "Valid Ed25519 signature over JCS-canonical payload",
    category: "signature",
    input: {
      payload: { ...validPayload },
      publicKeyJwk: { ...VALID_OPERATOR.jwk },
    },
    expected: { valid: true },
  };

  // Vector 2: Signed by VALID_OPERATOR but verified against WRONG_KEY
  const vector2: SignatureVector = {
    description: "Signature valid format but signed by wrong key",
    category: "signature",
    input: {
      payload: { ...validPayload },
      publicKeyJwk: { ...WRONG_KEY.jwk },
    },
    expected: { valid: false },
  };

  // Vector 3: Payload tampered after signing (resource changed)
  const tamperedPayload: Record<string, unknown> = {
    ...validPayload,
    resource: "https://example.com/api/other",
  };
  const vector3: SignatureVector = {
    description: "Payload tampered after signing (resource changed)",
    category: "signature",
    input: {
      payload: { ...tamperedPayload },
      publicKeyJwk: { ...VALID_OPERATOR.jwk },
    },
    expected: { valid: false },
  };

  // Vector 4: Truncated signature (not 64 bytes)
  const truncatedPayload: Record<string, unknown> = {
    ...payloadWithoutSig,
    signature: signatureB64.slice(0, 10),
  };
  const vector4: SignatureVector = {
    description: "Truncated signature (not 64 bytes)",
    category: "signature",
    input: {
      payload: { ...truncatedPayload },
      publicKeyJwk: { ...VALID_OPERATOR.jwk },
    },
    expected: { valid: false },
  };

  return [vector1, vector2, vector3, vector4];
}
