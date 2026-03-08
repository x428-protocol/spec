// verify-common.ts — cross-type verification error vectors

import { VALID_OPERATOR, WRONG_KEY } from "./keys.ts";
import {
  TEST_NONCE,
  TEST_RESOURCE,
  TEST_CURRENT_TIME,
  TOS_PRECONDITION,
  AGE_PRECONDITION,
  buildChallenge,
  buildPayload,
  signAndBuild,
  tosAttestation,
  ageAttestation,
} from "./challenges.ts";

interface VerifyVector {
  description: string;
  category: string;
  input: {
    challenge: Record<string, unknown>;
    attestationPayload: Record<string, unknown>;
    didDocument: Record<string, unknown>;
    nonceStore: string[];
    currentTime: string;
  };
  expected: {
    accept: boolean;
    errorCode?: string;
    tokenScope?: string;
  };
}

function makeVector(
  description: string,
  challenge: Record<string, unknown>,
  attestationPayload: Record<string, unknown>,
  expected: { accept: boolean; errorCode?: string; tokenScope?: string },
  opts?: {
    didDocument?: Record<string, unknown>;
    nonceStore?: string[];
    currentTime?: string;
  },
): VerifyVector {
  return {
    description,
    category: "verify",
    input: {
      challenge,
      attestationPayload,
      didDocument: opts?.didDocument ?? (VALID_OPERATOR.didDocument as Record<string, unknown>),
      nonceStore: opts?.nonceStore ?? [],
      currentTime: opts?.currentTime ?? TEST_CURRENT_TIME,
    },
    expected,
  };
}

export function generateVerifyCommonVectors(): VerifyVector[] {
  const vectors: VerifyVector[] = [];

  // Shared baseline challenge (TOS only)
  const challenge = buildChallenge([TOS_PRECONDITION]);

  // ── 1. Valid baseline ──────────────────────────────────────────────
  const validPayload = buildPayload([tosAttestation()]);
  vectors.push(
    makeVector(
      "Valid TOS self-attestation (baseline)",
      challenge,
      validPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
    ),
  );

  // ── 2. unsupported_version ─────────────────────────────────────────
  // Sign valid payload, then mutate x428Version
  const versionPayload = { ...validPayload, x428Version: 99 };
  vectors.push(
    makeVector(
      "Unsupported x428Version in payload",
      challenge,
      versionPayload,
      { accept: false, errorCode: "unsupported_version" },
    ),
  );

  // ── 3. malformed_payload ───────────────────────────────────────────
  // Build manually without attestations field, no valid signature
  const malformedPayload: Record<string, unknown> = {
    x428Version: 1,
    challenge: TEST_NONCE,
    resource: TEST_RESOURCE,
    operatorId: VALID_OPERATOR.did,
    // attestations intentionally omitted
    signature: "",
  };
  vectors.push(
    makeVector(
      "Malformed payload (missing attestations field)",
      challenge,
      malformedPayload,
      { accept: false, errorCode: "malformed_payload" },
    ),
  );

  // ── 4. challenge_mismatch ──────────────────────────────────────────
  // Sign valid payload, then mutate challenge nonce
  const mismatchNonce = "0000000000000000000000000000000000000000000000000000000000000000";
  const nonceMismatchPayload = { ...validPayload, challenge: mismatchNonce };
  vectors.push(
    makeVector(
      "Challenge nonce in payload does not match issued nonce",
      challenge,
      nonceMismatchPayload,
      { accept: false, errorCode: "challenge_mismatch" },
    ),
  );

  // ── 5. resource_mismatch ───────────────────────────────────────────
  // Sign valid payload, then mutate resource
  const resourceMismatchPayload = {
    ...validPayload,
    resource: "https://example.com/api/other",
  };
  vectors.push(
    makeVector(
      "Resource URI in payload does not match challenge",
      challenge,
      resourceMismatchPayload,
      { accept: false, errorCode: "resource_mismatch" },
    ),
  );

  // ── 6. challenge_expired ───────────────────────────────────────────
  // Valid payload, but currentTime is after expiresAt
  vectors.push(
    makeVector(
      "Challenge has expired (currentTime after expiresAt)",
      challenge,
      validPayload,
      { accept: false, errorCode: "challenge_expired" },
      { currentTime: "2025-03-06T13:00:00Z" },
    ),
  );

  // ── 7. nonce_replayed ──────────────────────────────────────────────
  // Valid payload, but nonce already in store
  vectors.push(
    makeVector(
      "Nonce already consumed (replay attack)",
      challenge,
      validPayload,
      { accept: false, errorCode: "nonce_replayed" },
      { nonceStore: [TEST_NONCE] },
    ),
  );

  // ── 8. unresolvable_operator ───────────────────────────────────────
  // Sign with VALID_OPERATOR key but use a different DID as operatorId
  const unresolvablePayload = buildPayload([tosAttestation()], {
    operatorId: "did:key:z6MkUnknown",
  });
  vectors.push(
    makeVector(
      "Operator DID does not match provided DID document",
      challenge,
      unresolvablePayload,
      { accept: false, errorCode: "unresolvable_operator" },
    ),
  );

  // ── 9. invalid_signature ───────────────────────────────────────────
  // Sign with WRONG_KEY but claim VALID_OPERATOR as operatorId
  const wrongKeyPayload = buildPayload(
    [tosAttestation()],
    undefined,
    WRONG_KEY.privateKey,
  );
  vectors.push(
    makeVector(
      "Signature signed by wrong key (does not match DID document key)",
      challenge,
      wrongKeyPayload,
      { accept: false, errorCode: "invalid_signature" },
    ),
  );

  // ── 10. missing_attestation ────────────────────────────────────────
  // Challenge requires TOS + AGE but payload only has TOS
  const multiChallenge = buildChallenge([TOS_PRECONDITION, AGE_PRECONDITION]);
  const incompletePayload = buildPayload([tosAttestation()]);
  vectors.push(
    makeVector(
      "Challenge requires TOS + AGE but payload only attests TOS",
      multiChallenge,
      incompletePayload,
      { accept: false, errorCode: "missing_attestation" },
    ),
  );

  // ── 11. unsupported_type ───────────────────────────────────────────
  // Challenge has an unknown precondition type
  const customPrecondition = {
    id: "custom-1",
    type: "custom_type",
    allowedAttestationMethods: ["self"],
  };
  const customChallenge = buildChallenge([customPrecondition]);
  const customAttestation = {
    preconditionId: "custom-1",
    type: "custom_type",
    method: "self",
    confirmedAt: "2025-03-06T11:55:00Z",
  };
  const customPayload = buildPayload([customAttestation]);
  vectors.push(
    makeVector(
      "Unknown precondition type in challenge (custom_type)",
      customChallenge,
      customPayload,
      { accept: false, errorCode: "unsupported_type" },
    ),
  );

  return vectors;
}
