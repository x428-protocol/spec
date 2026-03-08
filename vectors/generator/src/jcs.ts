// jcs.ts — JCS (RFC 8785) canonicalization test vectors

import canonicalize from "canonicalize";
import { hexEncode } from "./encoding.ts";
import { VALID_OPERATOR } from "./keys.ts";

const CHALLENGE_NONCE =
  "a3f8b2c9d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1";
const RESOURCE = "https://example.com/api/data";
const DOCUMENT_HASH =
  "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

interface JcsVector {
  description: string;
  category: string;
  input: Record<string, unknown>;
  expected: {
    canonicalJson: string;
    canonicalHex: string;
  };
}

function toCanonicalHex(canonicalJson: string): string {
  return hexEncode(new TextEncoder().encode(canonicalJson));
}

export function generateJcsVectors(): JcsVector[] {
  // ── Payload in declaration order (signature excluded per spec 4.1) ──
  const payloadForward: Record<string, unknown> = {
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

  // ── Same payload with keys in reverse order ─────────────────────────
  const payloadReverse: Record<string, unknown> = {
    attestations: [
      {
        documentHash: DOCUMENT_HASH,
        accepted: true,
        method: "self",
        preconditionId: "pc-tos-1",
      },
    ],
    operatorId: VALID_OPERATOR.did,
    resource: RESOURCE,
    challenge: CHALLENGE_NONCE,
    x428Version: 1,
  };

  // ── Multi-precondition payload (TOS + AGE) ──────────────────────────
  const payloadMulti: Record<string, unknown> = {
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
      {
        preconditionId: "pc-age-1",
        method: "self",
        minimumAge: 18,
        affirmed: true,
      },
    ],
  };

  const canonForward = canonicalize(payloadForward)!;
  const canonReverse = canonicalize(payloadReverse)!;
  const canonMulti = canonicalize(payloadMulti)!;

  return [
    {
      description:
        "AttestationPayload with keys in declaration order (signature excluded)",
      category: "jcs",
      input: payloadForward,
      expected: {
        canonicalJson: canonForward,
        canonicalHex: toCanonicalHex(canonForward),
      },
    },
    {
      description:
        "Same payload with keys in reverse order produces identical canonical form",
      category: "jcs",
      input: payloadReverse,
      expected: {
        canonicalJson: canonReverse,
        canonicalHex: toCanonicalHex(canonReverse),
      },
    },
    {
      description: "Multi-precondition payload (TOS + AGE) canonical form",
      category: "jcs",
      input: payloadMulti,
      expected: {
        canonicalJson: canonMulti,
        canonicalHex: toCanonicalHex(canonMulti),
      },
    },
  ];
}
