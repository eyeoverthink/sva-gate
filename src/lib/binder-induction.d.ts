export {
  induce,
  leaveOneOut,
  applySpec,
  novelWording,
} from '../index.js';

export function numberTokens(task: string): Array<Record<string, unknown>>;
export const shapeOf: (toks: Array<{ kind: string }>) => string;
export function questionWords(task: string): string[];
export function learnBlocks(pos: Array<{ task: string }>, neg: Array<{ task: string }>): unknown[];
export function contested(pos: Array<{ task: string }>, task: string): boolean;
export function wordingOf(task: string, kinds: string[]): string;
export function compileSpec(spec: Record<string, unknown>): (task: string) => Record<string, unknown> | null;
