// keys.ts — fixed test keypairs and DID documents for conformance vectors

import { ed25519 } from "@noble/curves/ed25519.js";
import { base64url, base58btc } from "./encoding.ts";

// ── Fixed seeds (deterministic, test-only) ──────────────────────────

const VALID_OPERATOR_SEED = new Uint8Array([
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
  22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
]);

const WRONG_KEY_SEED = new Uint8Array([
  32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14,
  13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
]);

const VC_ISSUER_SEED = new Uint8Array([
  10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160,
  170, 180, 190, 200, 210, 220, 230, 240, 250, 5, 15, 25, 35, 45, 55, 65,
]);

// ── Keypair type ────────────────────────────────────────────────────

export interface TestKeypair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
  did: string;
  jwk: { kty: string; crv: string; x: string };
  didDocument: Record<string, unknown>;
}

// ── Helper: derive a full keypair from a 32-byte seed ───────────────

function deriveKeypair(seed: Uint8Array): TestKeypair {
  const publicKey = ed25519.getPublicKey(seed);

  // did:key: multicodec ed25519-pub prefix 0xed 0x01 + raw public key
  const multicodecBytes = new Uint8Array(2 + publicKey.length);
  multicodecBytes[0] = 0xed;
  multicodecBytes[1] = 0x01;
  multicodecBytes.set(publicKey, 2);
  const did = `did:key:z${base58btc(multicodecBytes)}`;

  const jwk = {
    kty: "OKP" as const,
    crv: "Ed25519" as const,
    x: base64url(publicKey),
  };

  const didDocument = {
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/jwk/v1",
    ],
    id: did,
    verificationMethod: [
      {
        id: `${did}#key-1`,
        type: "JsonWebKey",
        controller: did,
        publicKeyJwk: { ...jwk },
      },
    ],
    assertionMethod: [`${did}#key-1`],
  };

  return {
    privateKey: seed,
    publicKey,
    did,
    jwk,
    didDocument,
  };
}

// ── Exported keypairs ───────────────────────────────────────────────

export const VALID_OPERATOR: TestKeypair = deriveKeypair(VALID_OPERATOR_SEED);
export const WRONG_KEY: TestKeypair = deriveKeypair(WRONG_KEY_SEED);
export const VC_ISSUER: TestKeypair = deriveKeypair(VC_ISSUER_SEED);
