export { detect, SealSession, MembraneLeak, MEMBRANE_NOTE } from './lib/membrane-core.js';
export { scanInjection, stripHidden, redactSecrets, wrapUntrusted, screenGoal } from './lib/sentinel.js';
export { StreamSealGuard, tailHoldLength, SECRET_PREFIXES } from './lib/stream-guard.js';
