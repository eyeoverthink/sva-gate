export {
  induce,
  leaveOneOut,
  applySpec,
  novelWording,
  explainApply,
  modifierWords,
} from '../index.js';

export function numberTokens(task: string): Array<Record<string, unknown>>;
export const shapeOf: (toks: Array<{ kind: string }>) => string;
export function questionWords(task: string): string[];
export function learnBlocks(pos: Array<{ task: string }>, neg: Array<{ task: string }>): { blockWords: string[]; contextBlock: { kinds: string[]; words: string[] } };
export function contested(pos: Array<{ task: string }>, task: string): { words: string[]; examples: Array<{ task: string }>; tooMany?: number };
export function wordingOf(task: string, kinds: string[]): string[];
/** Source text of a self-contained `function bind(task)`. */
export function compileSpec(spec: Record<string, unknown>): string;
