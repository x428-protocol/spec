import { writeFileSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OUTPUT_DIR = join(__dirname, "../../generated");

export function writeVectors(filename: string, vectors: unknown[]): void {
  mkdirSync(OUTPUT_DIR, { recursive: true });
  const path = join(OUTPUT_DIR, filename);
  writeFileSync(path, JSON.stringify(vectors, null, 2) + "\n");
  console.log(`wrote ${path} (${vectors.length} vectors)`);
}

import { generateJcsVectors } from "./jcs.ts";
import { generateSignatureVectors } from "./signature.ts";
import { generateVerifyCommonVectors } from "./verify-common.ts";
import { generateVerifyTosVectors } from "./verify-tos.ts";
import { generateVerifyAgeVectors } from "./verify-age.ts";
import { generateVerifyIdentityVectors } from "./verify-identity.ts";
import { generateVerifyMultiVectors, generateVerifySequenceVectors } from "./verify-multi.ts";
import { generateScopeVectors } from "./scope.ts";
import { generateRoutingVectors } from "./routing.ts";

console.log("x428 conformance vector generator");
console.log("==================================\n");

const jcsVectors = generateJcsVectors();
writeVectors("jcs.json", jcsVectors);

const signatureVectors = generateSignatureVectors();
writeVectors("signature.json", signatureVectors);

const verifyCommonVectors = generateVerifyCommonVectors();
writeVectors("verify-common.json", verifyCommonVectors);

const verifyTosVectors = generateVerifyTosVectors();
writeVectors("verify-tos.json", verifyTosVectors);

const verifyAgeVectors = generateVerifyAgeVectors();
writeVectors("verify-age.json", verifyAgeVectors);

const verifyIdentityVectors = generateVerifyIdentityVectors();
writeVectors("verify-identity.json", verifyIdentityVectors);

const verifyMultiVectors = generateVerifyMultiVectors();
writeVectors("verify-multi.json", verifyMultiVectors);

const verifySequenceVectors = generateVerifySequenceVectors();
writeVectors("verify-sequence.json", verifySequenceVectors);

const scopeVectors = generateScopeVectors();
writeVectors("scope.json", scopeVectors);

const routingVectors = generateRoutingVectors();
writeVectors("payload-routing.json", routingVectors);

const allVectorSets = [
  jcsVectors,
  signatureVectors,
  verifyCommonVectors,
  verifyTosVectors,
  verifyAgeVectors,
  verifyIdentityVectors,
  verifyMultiVectors,
  verifySequenceVectors,
  scopeVectors,
  routingVectors,
];
const totalVectors = allVectorSets.reduce((sum, v) => sum + v.length, 0);
const totalFiles = allVectorSets.length;

console.log(`\nDone! Generated ${totalVectors} vectors across ${totalFiles} files.`);
