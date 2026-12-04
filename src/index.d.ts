export function canonical(value: unknown): string;
export function sha256Hex(data: string | Uint8Array): string;
export function isValidRfc3339(s: string): boolean;

export interface Ed25519Keypair {
  publicKeyHex: string;
  seedHex: string;
  fxId: string;
  privateKey: unknown;
  publicKey: unknown;
}

export function generateEd25519Keypair(): Ed25519Keypair;
export function keypairFromSeedHex(seedHex: string): Ed25519Keypair;

export interface MintOptions {
  agencyName?: string;
  missionId?: string;
  rSan: Record<string, unknown>;
  events?: Array<{ kind?: string; actor?: string; ts?: string; data?: Record<string, unknown> }>;
  clockStatus?: 'attested' | 'drift' | 'unattested';
  issuedAt?: string;
  keypair?: Ed25519Keypair | null;
  seedHex?: string | null;
}

export interface MintResult {
  receipt: Record<string, unknown>;
  deliverable: string;
  opegEnvelope: Record<string, unknown>;
  publicKeyHex: string;
  fxId: string;
}

export function mintSvaEr1(opts: MintOptions): MintResult;

/** Whose signature counts. Without expectedPublicKeys an intact receipt is 'integrity_only' (ok: false). */
export interface TrustOptions {
  /** Hex Ed25519 public key(s) allowed to have signed. */
  expectedPublicKeys?: string | string[] | null;
  /** Accept any signer (1.x behaviour). Demos and migration only. */
  allowUnpinned?: boolean;
}

export interface SvaEr1Outcome {
  ok: boolean;
  outcome: 'verified' | 'verification_failed' | 'rejected_malformed' | 'integrity_only' | 'untrusted_signer';
  deliverable: 'verified' | 'not_checked' | 'verification_failed';
  clock: 'attested' | 'drift' | 'unattested' | 'verification_failed';
  signer?: string;
  trust?: 'pinned' | 'unpinned' | 'rejected';
  merkleEncoding?: 'rfc6962' | 'legacy-hex-text';
  reason?: string;
}

/** True for the small-order Ed25519 public keys, which verify any message without a private key. */
export function isSmallOrderKey(publicKeyHex: string): boolean;
export function evaluateSvaEr1(input: { receipt: Record<string, unknown>; deliverable?: string | Record<string, unknown> | null } & TrustOptions): SvaEr1Outcome;
export function evaluateAer1V04(receipt: Record<string, unknown>, opts?: { allowUnpinned?: boolean }): {
  ok: boolean;
  outcome: 'verified' | 'verification_failed' | 'integrity_only';
  clockAttestation: 'absent';
  issuerKeyBinding: 'absent';
  trust?: 'unsigned' | 'unpinned';
  reason?: string;
  payload?: Record<string, unknown>;
};
export function verifyAnyReceipt(receipt: Record<string, unknown>, opts?: { deliverable?: string | Record<string, unknown> | null } & TrustOptions): Record<string, unknown>;
export function evaluateOpeg1(doc: Record<string, unknown>, opts?: TrustOptions): {
  ok: boolean;
  gate: 'pass' | 'blocked' | 'integrity_only';
  receiptFormat: string;
  reason?: string;
  receiptOutcome: Record<string, unknown> | null;
};

export const JEV_SEMANTICS: 'stability-signal-not-correctness';
export function wilsonLower95(right: number, total: number, z?: number): number;
export function flatText(text: string): string;
export function extractFactualTerms(text: string): Set<string>;
export function evaluateSvaJev1(doc: Record<string, unknown>): { ok: boolean; mode: string; reason?: string; [k: string]: unknown };

export function detect(text: string): Array<{ type: string; value: string; start: number; end: number }>;
export class SealSession {
  apply(text: string, findings: unknown[]): string;
  restore(text: string): string;
  audit(outbound: string): { clean: boolean; leaks: unknown[] };
}
export class StreamSealGuard {
  session: SealSession;
  push(chunk: string): string;
  flush(): string;
}
export function scanInjection(text: string): { suspicious: boolean; reasons: string[] };

export function induce(
  pos: Array<{ task: string; input: Record<string, unknown> }>,
  neg: Array<{ task: string }>,
  skill: { params?: { properties?: Record<string, unknown> } },
): { spec?: Record<string, unknown>; error?: string };
export function leaveOneOut(
  pos: Array<{ task: string; input: Record<string, unknown> }>,
  neg: Array<{ task: string }>,
  skill: { params?: { properties?: Record<string, unknown> } },
): Array<{ ok: boolean; [k: string]: unknown }>;
export function applySpec(spec: Record<string, unknown>, task: string): Record<string, unknown> | null;
export function novelWording(pos: Array<{ task: string }>, task: string): string[];

export const MCP_TOOLS: Array<{ name: string; description: string; inputSchema: Record<string, unknown> }>;
export function createMcpHandler(): (req: Record<string, unknown>) => Record<string, unknown> | null;
export function startStdioMcpServer(): void;
