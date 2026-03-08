// verify-age.ts — AGE verification vectors with VC support

import { ed25519 } from "@noble/curves/ed25519.js";
import canonicalize from "canonicalize";
import { base64url } from "./encoding.ts";
import { VALID_OPERATOR, VC_ISSUER } from "./keys.ts";
import {
  TEST_RESOURCE,
  TEST_CURRENT_TIME,
  TEST_CONFIRMED_AT,
  AGE_PRECONDITION,
  buildChallenge,
  buildPayload,
  ageAttestation,
} from "./challenges.ts";

// ── VC builder helpers ──────────────────────────────────────────────

/** Build a minimal W3C VC for age threshold, signed by the given issuer key. */
function buildAgeVc(
  issuerDid: string,
  subjectDid: string,
  claims: Record<string, unknown>,
  signingKey: Uint8Array,
): Record<string, unknown> {
  const vcWithoutProof: Record<string, unknown> = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "AgeCredential"],
    issuer: issuerDid,
    credentialSubject: {
      id: subjectDid,
      ...claims,
    },
  };

  // Sign the JCS-canonical form of the VC without proof
  const canonical = canonicalize(vcWithoutProof)!;
  const canonicalBytes = new TextEncoder().encode(canonical);
  const signatureBytes = ed25519.sign(canonicalBytes, signingKey);

  return {
    ...vcWithoutProof,
    proof: {
      type: "DataIntegrityProof",
      cryptosuite: "eddsa-rdfc-2022",
      verificationMethod: `${issuerDid}#key-1`,
      proofPurpose: "assertionMethod",
      proofValue: base64url(signatureBytes),
    },
  };
}

// ── Vector shape ────────────────────────────────────────────────────

interface VerifyAgeVector {
  description: string;
  category: string;
  input: {
    challenge: Record<string, unknown>;
    attestationPayload: Record<string, unknown>;
    didDocument: Record<string, unknown>;
    vcIssuerDidDocument?: Record<string, unknown>;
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
    vcIssuerDidDocument?: Record<string, unknown>;
  },
): VerifyAgeVector {
  const vector: VerifyAgeVector = {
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
  if (opts?.vcIssuerDidDocument) {
    vector.input.vcIssuerDidDocument = opts.vcIssuerDidDocument;
  }
  return vector;
}

// ── Generator ───────────────────────────────────────────────────────

export function generateVerifyAgeVectors(): VerifyAgeVector[] {
  const vectors: VerifyAgeVector[] = [];

  // ── 1. Valid AGE self-attestation accepted ─────────────────────────
  const selfChallenge = buildChallenge([AGE_PRECONDITION]);
  const selfPayload = buildPayload([ageAttestation()]);
  vectors.push(
    makeVector(
      "Valid AGE self-attestation accepted",
      selfChallenge,
      selfPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
    ),
  );

  // ── 2. Valid AGE VC attestation (threshold claim, no birthdate) ───
  const vcPrecondition = {
    ...AGE_PRECONDITION,
    acceptedVcIssuers: [VC_ISSUER.did],
  };
  const vcChallenge = buildChallenge([vcPrecondition]);
  const validVc = buildAgeVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    { ageOver: 18 },
    VC_ISSUER.privateKey,
  );
  const vcAttestation: Record<string, unknown> = {
    preconditionId: AGE_PRECONDITION.id,
    type: "age",
    method: "vc",
    vc: validVc,
  };
  const vcPayload = buildPayload([vcAttestation]);
  vectors.push(
    makeVector(
      "Valid AGE VC attestation (threshold claim, no birthdate)",
      vcChallenge,
      vcPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  // ── 3. AGE method not accepted — VC when only self allowed ────────
  const selfOnlyPrecondition = {
    ...AGE_PRECONDITION,
    allowedAttestationMethods: ["self"],
  };
  const selfOnlyChallenge = buildChallenge([selfOnlyPrecondition]);
  const vcForSelfOnly = buildAgeVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    { ageOver: 18 },
    VC_ISSUER.privateKey,
  );
  const vcAttestationForSelfOnly: Record<string, unknown> = {
    preconditionId: AGE_PRECONDITION.id,
    type: "age",
    method: "vc",
    vc: vcForSelfOnly,
  };
  const methodNotAcceptedPayload = buildPayload([vcAttestationForSelfOnly]);
  vectors.push(
    makeVector(
      "AGE method not accepted",
      selfOnlyChallenge,
      methodNotAcceptedPayload,
      { accept: false, errorCode: "method_not_accepted" },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  // ── 4. AGE VC verification failed — VC contains birthdate ─────────
  // Section 10: AGE VC MUST use threshold claims only, MUST NOT
  // contain birthdate or exact age. Even with a valid proof,
  // implementations MUST reject VCs that violate this privacy rule.
  const birthdateVc = buildAgeVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    { ageOver: 18, birthdate: "1990-01-01" },
    VC_ISSUER.privateKey,
  );
  const birthdateAttestation: Record<string, unknown> = {
    preconditionId: AGE_PRECONDITION.id,
    type: "age",
    method: "vc",
    vc: birthdateVc,
  };
  const birthdatePayload = buildPayload([birthdateAttestation]);
  vectors.push(
    makeVector(
      "AGE VC verification failed - VC contains birthdate (privacy violation)",
      vcChallenge, // uses acceptedVcIssuers: [VC_ISSUER.did]
      birthdatePayload,
      { accept: false, errorCode: "vc_verification_failed" },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  return vectors;
}
