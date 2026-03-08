// verify-multi.ts — multi-precondition and sequence verification vectors

import { VALID_OPERATOR } from "./keys.ts";
import {
  TEST_NONCE,
  TEST_RESOURCE,
  TEST_CURRENT_TIME,
  TOS_PRECONDITION,
  AGE_PRECONDITION,
  buildChallenge,
  buildPayload,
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

interface VerifySequenceStep {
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

interface VerifySequenceVector {
  description: string;
  category: string;
  steps: VerifySequenceStep[];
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
      didDocument:
        opts?.didDocument ??
        (VALID_OPERATOR.didDocument as Record<string, unknown>),
      nonceStore: opts?.nonceStore ?? [],
      currentTime: opts?.currentTime ?? TEST_CURRENT_TIME,
    },
    expected,
  };
}

export function generateVerifyMultiVectors(): VerifyVector[] {
  const vectors: VerifyVector[] = [];

  const multiChallenge = buildChallenge([TOS_PRECONDITION, AGE_PRECONDITION]);

  // ── 1. Valid TOS + AGE combined attestation ─────────────────────────
  const validMultiPayload = buildPayload([tosAttestation(), ageAttestation()]);
  vectors.push(
    makeVector(
      "Valid TOS + AGE combined attestation",
      multiChallenge,
      validMultiPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
    ),
  );

  // ── 2. Missing attestation — TOS + AGE challenge but only TOS ──────
  const tosOnlyPayload = buildPayload([tosAttestation()]);
  vectors.push(
    makeVector(
      "Missing attestation — TOS + AGE challenge but only TOS provided",
      multiChallenge,
      tosOnlyPayload,
      { accept: false, errorCode: "missing_attestation" },
    ),
  );

  // ── 3. Wrong preconditionId — references ID not in challenge ───────
  const tosChallenge = buildChallenge([TOS_PRECONDITION]);
  const wrongIdPayload = buildPayload([
    tosAttestation({ preconditionId: "nonexistent-id" }),
  ]);
  vectors.push(
    makeVector(
      "Wrong preconditionId — attestation references ID not in challenge",
      tosChallenge,
      wrongIdPayload,
      { accept: false, errorCode: "missing_attestation" },
    ),
  );

  return vectors;
}

export function generateVerifySequenceVectors(): VerifySequenceVector[] {
  const vectors: VerifySequenceVector[] = [];

  // ── 1. Nonce replay — second use of same nonce rejected ────────────
  const challenge = buildChallenge([TOS_PRECONDITION]);
  const validPayload = buildPayload([tosAttestation()]);
  const didDocument =
    VALID_OPERATOR.didDocument as Record<string, unknown>;

  vectors.push({
    description: "Nonce replay — second use of same nonce rejected",
    category: "verify-sequence",
    steps: [
      {
        input: {
          challenge,
          attestationPayload: validPayload,
          didDocument,
          nonceStore: [],
          currentTime: TEST_CURRENT_TIME,
        },
        expected: {
          accept: true,
          tokenScope: TEST_RESOURCE,
        },
      },
      {
        input: {
          challenge,
          attestationPayload: validPayload,
          didDocument,
          nonceStore: [TEST_NONCE],
          currentTime: TEST_CURRENT_TIME,
        },
        expected: {
          accept: false,
          errorCode: "nonce_replayed",
        },
      },
    ],
  });

  return vectors;
}
