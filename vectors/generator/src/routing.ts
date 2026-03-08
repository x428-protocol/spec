// routing.ts — Payload routing test vectors (header vs body form)

import canonicalize from "canonicalize";
import { buildPayload, tosAttestation } from "./challenges.ts";

const ROUTING_THRESHOLD = 8192; // 8 KB in bytes

interface RoutingVector {
  description: string;
  category: string;
  input: {
    serializedPayload: string;
    serializedSize: number;
  };
  expected: {
    form: "header" | "body";
  };
}

export function generateRoutingVectors(): RoutingVector[] {
  const vectors: RoutingVector[] = [];

  // Vector 1: Small payload — should use header form
  const smallPayload = buildPayload([tosAttestation()]);
  const smallSerialized = canonicalize(smallPayload)!;
  const smallSize = new TextEncoder().encode(smallSerialized).length;

  vectors.push({
    description:
      "Small payload uses header form (under 8 KB threshold)",
    category: "routing",
    input: {
      serializedPayload: smallSerialized,
      serializedSize: smallSize,
    },
    expected: { form: "header" },
  });

  // Vector 2: Large payload — should use body form
  // Build many attestation objects with long strings to exceed 8 KB
  const manyAttestations: Record<string, unknown>[] = [];
  for (let i = 0; i < 50; i++) {
    manyAttestations.push(
      tosAttestation({
        preconditionId: `tos-precondition-${i.toString().padStart(4, "0")}`,
        documentHash:
          "sha256-" + "a".repeat(200) + i.toString().padStart(4, "0"),
      }),
    );
  }

  const largePayload = buildPayload(manyAttestations);
  const largeSerialized = canonicalize(largePayload)!;
  const largeSize = new TextEncoder().encode(largeSerialized).length;

  if (largeSize <= ROUTING_THRESHOLD) {
    throw new Error(
      `Large payload is only ${largeSize} bytes, need > ${ROUTING_THRESHOLD}`,
    );
  }

  vectors.push({
    description:
      "Large payload uses body form (exceeds 8 KB threshold)",
    category: "routing",
    input: {
      serializedPayload: largeSerialized,
      serializedSize: largeSize,
    },
    expected: { form: "body" },
  });

  return vectors;
}
