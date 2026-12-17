// Crystal Extractor: seal -> crystallize -> OPEG -> receipt in one zero-LLM pipeline.
export const CRYSTAL_SPEC: 'sva-crystal/1';
export const EXTRACT_SPEC: 'sva-crystal-extract/1';

export interface CrystalExample { task: string; input: Record<string, number | number[]>; }
export interface CrystalSkill { name?: string; params?: { properties?: Record<string, unknown> }; properties?: Record<string, unknown>; }
export interface Crystal {
  spec: 'sva-crystal/1';
  skill: string;
  fields: string[];
  vsc: Record<string, unknown>;
  knownWording: string[];
  examples: number;
  leaveOneOut: { passed: number; total: number; ok: boolean };
  binderSha256: string;
  crystalSha256: string;
  crystalId: string;
}
export interface ExtractionPolicy {
  required?: string[];
  ranges?: Record<string, { min?: number; max?: number }>;
  integers?: string[];
  allowQuarantine?: boolean;
}
export interface SealForExtraction {
  ok: boolean;
  verdict: 'ALLOW' | 'QUARANTINE' | 'BLOCK';
  sealedText: string;
  redactions: number;
  audit: { clean: boolean; leaks: string[] };
  injection: { score: number; flags: string[]; suspicious: boolean };
}
export interface CrystalVerification {
  ok: boolean;
  outcome: string;
  trust?: string;
  receipt: Record<string, unknown>;
  bindings: { sealedInput?: boolean; crystal?: boolean; output?: boolean };
  verdict?: 'pass' | 'blocked';
  reason: string | null;
  pinnedTo?: 'minter-key' | 'caller-key';
}
export interface CrystalExtractionResult {
  ok: boolean;
  status: 'extracted' | 'blocked';
  stage: 'seal' | 'crystallize' | 'extract' | 'policy' | 'receipt' | null;
  reasons: string[];
  fields: Record<string, number | number[]> | null;
  llmTokens: 0;
  sealed: { verdict: string; ok: boolean; redactions: number; audit: { clean: boolean; leaks: string[] }; injection: Record<string, unknown>; sealedText: string | null; sealedInputSha256: string };
  crystal: Crystal | null;
  crystalId: string | null;
  crystalSource: 'induced' | 'cache' | 'provided' | null;
  reused: boolean;
  induction: { ran: boolean; leaveOneOut: { passed: number; total: number; ok: boolean } | null; error: string | null };
  opeg: { gate: 'pass' | 'blocked' | 'integrity_only'; ok: boolean; reason: string; envelopeReason: string | null; policy: { ok: boolean; evaluated: boolean; violations: string[] }; receiptFormat: string };
  receipt: Record<string, unknown>;
  deliverable: string;
  opegEnvelope: Record<string, unknown>;
  publicKeyHex: string;
  fxId: string;
  verification: CrystalVerification;
  timings: { sealMs: number; crystalMs: number; opegMs: number; receiptMs: number; verifyMs: number; totalMs: number };
}
export interface CrystalExtractOptions {
  examples?: CrystalExample[];
  negatives?: Array<{ task: string } | string>;
  skill?: CrystalSkill;
  crystal?: Crystal;
  crystalId?: string;
  policy?: ExtractionPolicy;
  missionId?: string;
  agencyName?: string;
  clockStatus?: 'attested' | 'drift' | 'unattested';
  issuedAt?: string;
  seedHex?: string;
  keypair?: unknown;
  expectedPublicKeys?: string[];
}

export function sealForExtraction(text: string): SealForExtraction;
export function induceCrystal(input: { examples: CrystalExample[]; negatives?: Array<{ task: string } | string>; skill?: CrystalSkill }): { ok: boolean; crystal: Crystal | null; error: string | null; leaveOneOut: { passed: number; total: number; ok: boolean } | null; redactions: number };
export function verifyCrystal(crystal: unknown): { ok: boolean; reason: string | null };
export function applyCrystal(crystal: Crystal, sealedText: string): { fields: Record<string, number | number[]> | null; refused: string | null; detail: unknown };
export function evaluateExtractionPolicy(input: { fields: unknown; expectedFields?: string[]; policy?: ExtractionPolicy }): { ok: boolean; violations: string[] };
export function verifyCrystalExtraction(input: {
  receipt: unknown;
  deliverable?: string | null;
  expectedPublicKeys?: string[] | null;
  allowUnpinned?: boolean;
  sealedText?: string;
  crystal?: Crystal;
  fields?: Record<string, unknown>;
}): CrystalVerification;
export function crystalExtract(input: CrystalExtractOptions & { text: string }): CrystalExtractionResult;
export class CrystalExtractor {
  constructor(opts?: { seedHex?: string | null; keypair?: unknown; agencyName?: string; maxCrystals?: number; clockStatus?: 'attested' | 'drift' | 'unattested' });
  readonly publicKeyHex: string;
  stats: { extractions: number; hits: number; misses: number; inductions: number; inductionFailures: number; passed: number; blocked: number; llmTokens: number };
  induce(input: { examples: CrystalExample[]; negatives?: Array<{ task: string } | string>; skill?: CrystalSkill }): { ok: boolean; crystal: Crystal | null; error: string | null; leaveOneOut: { passed: number; total: number; ok: boolean } | null; redactions: number; cached: boolean };
  getCrystal(crystalId: string): Crystal | null;
  extract(text: string, opts?: CrystalExtractOptions): CrystalExtractionResult;
  extractMany(texts: string[], opts?: CrystalExtractOptions): CrystalExtractionResult[];
}
