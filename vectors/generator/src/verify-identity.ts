// verify-identity.ts — IDENTITY verification vectors

import { VALID_OPERATOR } from "./keys.ts";
import {
  TEST_RESOURCE,
  TEST_CURRENT_TIME,
  IDENTITY_PRECONDITION,
  buildChallenge,
  buildPayload,
  identityAttestation,
} from "./challenges.ts";

// ── Vector shape ────────────────────────────────────────────────────

interface VerifyIdentityVector {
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
): VerifyIdentityVector {
  return {
    description,
    category: "verify",
    input: {
      challenge,
      attestationPayload,
      didDocument: VALID_OPERATOR.didDocument as Record<string, unknown>,
      nonceStore: [],
      currentTime: TEST_CURRENT_TIME,
    },
    expected,
  };
}

// ── Generator ───────────────────────────────────────────────────────

export function generateVerifyIdentityVectors(): VerifyIdentityVector[] {
  const vectors: VerifyIdentityVector[] = [];

  // ── 1. Valid IDENTITY self-attestation accepted ────────────────────
  const selfChallenge = buildChallenge([IDENTITY_PRECONDITION]);
  const selfPayload = buildPayload([identityAttestation()]);
  vectors.push(
    makeVector(
      "Valid IDENTITY self-attestation accepted",
      selfChallenge,
      selfPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
    ),
  );

  // ── 2. IDENTITY method not accepted — VC method reserved in v0.1 ──
  // Spec Section 5.4: "vc" is reserved; implementations MUST return
  // method_not_accepted if presented in an attestation.
  const vcAttestation = identityAttestation({ method: "vc" });
  const vcPayload = buildPayload([vcAttestation]);
  vectors.push(
    makeVector(
      "IDENTITY method not accepted - VC method reserved in v0.1",
      selfChallenge, // challenge allows only "self"
      vcPayload,
      { accept: false, errorCode: "method_not_accepted" },
    ),
  );

  // ── 3. IDENTITY method not accepted — gov method reserved in v0.1 ─
  // Spec Section 5.4: "gov" is reserved; implementations MUST return
  // method_not_accepted if presented in an attestation.
  const govAttestation = identityAttestation({ method: "gov" });
  const govPayload = buildPayload([govAttestation]);
  vectors.push(
    makeVector(
      "IDENTITY method not accepted - gov method reserved in v0.1",
      selfChallenge, // challenge allows only "self"
      govPayload,
      { accept: false, errorCode: "method_not_accepted" },
    ),
  );

  return vectors;
}
