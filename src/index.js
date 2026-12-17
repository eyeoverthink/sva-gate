// @eyeoverthink/sva-gate — Zero-dependency 3-layer verification SDK for AI agents.
export {
  canonical,
  sha256Hex,
  isValidRfc3339,
  generateEd25519Keypair,
  keypairFromSeedHex,
  mintSvaEr1,
  evaluateSvaEr1,
  evaluateAer1V04,
  verifyAnyReceipt,
  evaluateOpeg1,
  isSmallOrderKey,
} from './receipt.js';

export {
  detect,
  SealSession,
  MembraneLeak,
  MEMBRANE_NOTE,
  scanInjection,
  stripHidden,
  redactSecrets,
  wrapUntrusted,
  screenGoal,
  StreamSealGuard,
  tailHoldLength,
  SECRET_PREFIXES,
  PRIMARY_REDACTION_RULES,
  scanPromptInjection,
  auditSealedOutput,
  sealTextHardened,
} from './membrane.js';

export {
  JEV_SEMANTICS,
  JEV_CHOICES,
  wilsonLower95,
  flatText,
  extractFactualTerms,
  evaluateSvaJev1,
} from './lib/judge-verify.js';

export {
  induce,
  leaveOneOut,
  applySpec,
  explainApply,
  modifierWords,
  novelWording,
} from './lib/binder-induction.js';

export {
  CRYSTAL_SPEC,
  EXTRACT_SPEC,
  CrystalExtractor,
  crystalExtract,
  sealForExtraction,
  induceCrystal,
  applyCrystal,
  verifyCrystal,
  evaluateExtractionPolicy,
  verifyCrystalExtraction,
} from './lib/crystal-extractor.js';

export { createMcpHandler, MCP_TOOLS, startStdioMcpServer } from './mcp-server.js';
