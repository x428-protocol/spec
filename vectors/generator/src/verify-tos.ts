// verify-tos.ts — TOS verification vectors with VC support

import { ed25519 } from "@noble/curves/ed25519.js";
import canonicalize from "canonicalize";
import { base64url } from "./encoding.ts";
import { VALID_OPERATOR, WRONG_KEY, VC_ISSUER } from "./keys.ts";
import {
  TEST_RESOURCE,
  TEST_CURRENT_TIME,
  TEST_DOC_HASH,
  TEST_CONFIRMED_AT,
  TOS_PRECONDITION,
  buildChallenge,
  buildPayload,
  tosAttestation,
} from "./challenges.ts";

// ── VC builder helpers ──────────────────────────────────────────────

/** Build a minimal W3C VC for TOS acceptance, signed by the given issuer key. */
function buildTosVc(
  issuerDid: string,
  subjectDid: string,
  documentHash: string,
  signingKey: Uint8Array,
): Record<string, unknown> {
  const vcWithoutProof: Record<string, unknown> = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "TosAcceptanceCredential"],
    issuer: issuerDid,
    credentialSubject: {
      id: subjectDid,
      documentHash,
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

interface VerifyTosVector {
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
): VerifyTosVector {
  const vector: VerifyTosVector = {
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

export function generateVerifyTosVectors(): VerifyTosVector[] {
  const vectors: VerifyTosVector[] = [];

  // ── 1. Valid TOS self-attestation accepted ─────────────────────────
  const selfChallenge = buildChallenge([TOS_PRECONDITION]);
  const selfPayload = buildPayload([tosAttestation()]);
  vectors.push(
    makeVector(
      "Valid TOS self-attestation accepted",
      selfChallenge,
      selfPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
    ),
  );

  // ── 2. Valid TOS VC attestation accepted ──────────────────────────
  const vcPrecondition = {
    ...TOS_PRECONDITION,
    acceptedVcIssuers: [VC_ISSUER.did],
  };
  const vcChallenge = buildChallenge([vcPrecondition]);
  const validVc = buildTosVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    TEST_DOC_HASH,
    VC_ISSUER.privateKey,
  );
  const vcAttestation: Record<string, unknown> = {
    preconditionId: "tos-v2-main",
    type: "tos",
    method: "vc",
    vc: validVc,
  };
  const vcPayload = buildPayload([vcAttestation]);
  vectors.push(
    makeVector(
      "Valid TOS VC attestation accepted",
      vcChallenge,
      vcPayload,
      { accept: true, tokenScope: TEST_RESOURCE },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  // ── 3. TOS document hash mismatch ─────────────────────────────────
  const wrongHash =
    "sha256-0000000000000000000000000000000000000000000000000000000000000000";
  const wrongHashAttestation = tosAttestation({ documentHash: wrongHash });
  // Must re-sign the payload since the hash is inside attestations
  const wrongHashPayload = buildPayload([wrongHashAttestation]);
  vectors.push(
    makeVector(
      "TOS document hash mismatch",
      selfChallenge,
      wrongHashPayload,
      { accept: false, errorCode: "document_hash_mismatch" },
    ),
  );

  // ── 4. TOS method not accepted — VC when only self allowed ────────
  const selfOnlyPrecondition = {
    ...TOS_PRECONDITION,
    allowedAttestationMethods: ["self"],
  };
  const selfOnlyChallenge = buildChallenge([selfOnlyPrecondition]);
  // Use a VC attestation against a self-only challenge
  const vcForSelfOnly = buildTosVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    TEST_DOC_HASH,
    VC_ISSUER.privateKey,
  );
  const vcAttestationForSelfOnly: Record<string, unknown> = {
    preconditionId: "tos-v2-main",
    type: "tos",
    method: "vc",
    vc: vcForSelfOnly,
  };
  const methodNotAcceptedPayload = buildPayload([vcAttestationForSelfOnly]);
  vectors.push(
    makeVector(
      "TOS method not accepted - VC when only self allowed",
      selfOnlyChallenge,
      methodNotAcceptedPayload,
      { accept: false, errorCode: "method_not_accepted" },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  // ── 5. TOS VC issuer not in accepted list ─────────────────────────
  const otherIssuerPrecondition = {
    ...TOS_PRECONDITION,
    acceptedVcIssuers: ["did:web:other-issuer.example.com"],
  };
  const otherIssuerChallenge = buildChallenge([otherIssuerPrecondition]);
  // VC is signed by VC_ISSUER, but challenge only accepts a different issuer
  const vcForWrongIssuer = buildTosVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    TEST_DOC_HASH,
    VC_ISSUER.privateKey,
  );
  const wrongIssuerAttestation: Record<string, unknown> = {
    preconditionId: "tos-v2-main",
    type: "tos",
    method: "vc",
    vc: vcForWrongIssuer,
  };
  const wrongIssuerPayload = buildPayload([wrongIssuerAttestation]);
  vectors.push(
    makeVector(
      "TOS VC issuer not in accepted list",
      otherIssuerChallenge,
      wrongIssuerPayload,
      { accept: false, errorCode: "vc_issuer_not_accepted" },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  // ── 6. TOS VC verification failed — bad proof ─────────────────────
  const badProofVc = buildTosVc(
    VC_ISSUER.did,
    VALID_OPERATOR.did,
    TEST_DOC_HASH,
    WRONG_KEY.privateKey, // signed with wrong key, not VC_ISSUER's key
  );
  const badProofAttestation: Record<string, unknown> = {
    preconditionId: "tos-v2-main",
    type: "tos",
    method: "vc",
    vc: badProofVc,
  };
  const badProofPayload = buildPayload([badProofAttestation]);
  vectors.push(
    makeVector(
      "TOS VC verification failed - bad proof",
      vcChallenge, // uses acceptedVcIssuers: [VC_ISSUER.did]
      badProofPayload,
      { accept: false, errorCode: "vc_verification_failed" },
      { vcIssuerDidDocument: VC_ISSUER.didDocument as Record<string, unknown> },
    ),
  );

  return vectors;
}
