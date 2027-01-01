/**
 * Public-key algorithm names and structural metadata for the WKD kernel.
 *
 * Code points 30-36 are assigned by RFC 9980; 37-44 are specified by the
 * Internet-Draft draft-ietf-openpgp-nist-bp-comp and remain unassigned by IANA.
 * The names and material lengths match rnp's algorithm registry.
 */

export type AlgorithmSource =
  | "RFC 9980"
  | "draft-ietf-openpgp-nist-bp-comp";

interface PqcAlgorithm {
  name: string;
  source: AlgorithmSource;
  /** Exact public key material length in bytes (RFC 9980 / draft format). */
  materialBytes: number;
}

const CLASSICAL_NAMES: Record<number, string> = {
  1: "RSA",
  2: "RSA Encrypt-Only",
  3: "RSA Sign-Only",
  16: "ElGamal",
  17: "DSA",
  18: "ECDH",
  19: "ECDSA",
  22: "EdDSA",
  25: "X25519",
  26: "X448",
  27: "Ed25519",
  28: "Ed448",
};

const PQC_ALGORITHMS: Record<number, PqcAlgorithm> = {
  30: { name: "ML-DSA-65 + Ed25519", source: "RFC 9980", materialBytes: 32 + 1952 },
  31: { name: "ML-DSA-87 + Ed448", source: "RFC 9980", materialBytes: 57 + 2592 },
  32: { name: "SLH-DSA-SHAKE-128s", source: "RFC 9980", materialBytes: 32 },
  33: { name: "SLH-DSA-SHAKE-128f", source: "RFC 9980", materialBytes: 32 },
  34: { name: "SLH-DSA-SHAKE-256s", source: "RFC 9980", materialBytes: 64 },
  35: { name: "ML-KEM-768 + X25519", source: "RFC 9980", materialBytes: 32 + 1184 },
  36: { name: "ML-KEM-1024 + X448", source: "RFC 9980", materialBytes: 56 + 1568 },
  37: {
    name: "ML-KEM-768 + NIST P-384",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 97 + 1184,
  },
  38: {
    name: "ML-KEM-1024 + NIST P-521",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 133 + 1568,
  },
  39: {
    name: "ML-KEM-768 + brainpoolP384r1",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 97 + 1184,
  },
  40: {
    name: "ML-KEM-1024 + brainpoolP512r1",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 129 + 1568,
  },
  41: {
    name: "ML-DSA-65 + NIST P-384",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 97 + 1952,
  },
  42: {
    name: "ML-DSA-87 + NIST P-521",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 133 + 2592,
  },
  43: {
    name: "ML-DSA-65 + brainpoolP384r1",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 97 + 1952,
  },
  44: {
    name: "ML-DSA-87 + brainpoolP512r1",
    source: "draft-ietf-openpgp-nist-bp-comp",
    materialBytes: 129 + 2592,
  },
};

export function algorithmName(algorithm: number): string {
  return PQC_ALGORITHMS[algorithm]?.name ?? CLASSICAL_NAMES[algorithm] ?? `Algorithm ${algorithm}`;
}

export function algorithmSource(algorithm: number): AlgorithmSource | null {
  return PQC_ALGORITHMS[algorithm]?.source ?? null;
}

export function algorithmIsDraft(algorithm: number): boolean {
  return algorithmSource(algorithm) === "draft-ietf-openpgp-nist-bp-comp";
}

export function algorithmPublicKeyMaterialLength(algorithm: number): number | null {
  return PQC_ALGORITHMS[algorithm]?.materialBytes ?? null;
}

export function isPostQuantumAlgorithm(algorithm: number): boolean {
  return PQC_ALGORITHMS[algorithm] !== undefined;
}
