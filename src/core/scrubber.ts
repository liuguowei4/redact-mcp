import { createHash } from 'node:crypto';
import { compileRules, type Category, type InvalidPattern } from './rules.js';

export const REDACTION_MODES = Object.freeze(['placeholder', 'mask', 'hash'] as const);
export type RedactionMode = (typeof REDACTION_MODES)[number];

export interface ScrubInput {
  text: string;
  mode?: RedactionMode | undefined;
  /** Reuse a placeholder for exact repeats in the same category and call. Defaults to false. */
  stablePlaceholders?: boolean | undefined;
  /** Trusted JavaScript regex sources, matched globally in Unicode mode. */
  customPatterns?: readonly string[] | undefined;
}

export type ScrubResult = {
  redactedText: string;
  findingsCount: number;
  categories: Category[];
  retryable: false;
};

export type ScrubError = InvalidPattern | {
  code: 'INVALID_INPUT';
  message: string;
  retryable: false;
};

export type ScanInput = Pick<ScrubInput, 'text' | 'customPatterns'>;
export type ScanResult = Pick<ScrubResult, 'findingsCount' | 'categories'>;
export type ScanError = ScrubError;

interface Finding {
  start: number;
  end: number;
  category: Category;
}

function invalidText(): ScanError {
  return { code: 'INVALID_INPUT', message: 'Expected text to be a string.', retryable: false };
}

function scan(text: string, customPatterns: readonly string[] = []): Finding[] | ScrubError {
  if (!Array.isArray(customPatterns) || customPatterns.some((source) => typeof source !== 'string')) {
    return { code: 'INVALID_INPUT', message: 'Expected customPatterns to be an array of strings.', retryable: false };
  }

  const rules = compileRules(customPatterns);
  if ('code' in rules) return rules;
  const findings: Finding[] = [];
  for (const { category, pattern } of rules) {
    try {
      // matchAll automatically advances past zero-width matches.
      for (const match of text.matchAll(pattern)) {
        if (!match[0]) continue;
        findings.push({ start: match.index, end: match.index + match[0].length, category });
      }
    } catch (error) {
      // V8 can defer regex compilation until the first match.
      if (category !== 'CUSTOM') throw error;
      return { code: 'INVALID_PATTERN', message: 'Cannot execute custom pattern.', retryable: false };
    }
  }

  // Stable sorting favors built-ins on ties. Union overlapping spans before
  // replacing anything, so no suffix leaks or generated labels get rescanned.
  findings.sort((a, b) => a.start - b.start);
  const merged: Finding[] = [];
  for (const finding of findings) {
    const previous = merged.at(-1);
    if (previous && finding.start < previous.end) {
      previous.end = Math.max(previous.end, finding.end);
    } else {
      merged.push(finding);
    }
  }
  return merged;
}

/**
 * Count matches locally and list distinct categories in first-seen order.
 * No replacement text is constructed. Use 'code' in result to detect errors.
 */
export function scanLocalText(input: ScanInput): ScanResult | ScanError {
  const text = input?.text;
  if (typeof text !== 'string') return invalidText();
  const findings = scan(text, input.customPatterns);
  if ('code' in findings) return findings;
  const categories = new Set<Category>();
  for (const { category } of findings) categories.add(category);
  return { findingsCount: findings.length, categories: [...categories] };
}

function replaceValue(value: string, category: Category, ordinal: number, mode: RedactionMode): string {
  switch (mode) {
    case 'placeholder':
      return `[${category}_${ordinal}]`;
    case 'hash': {
      const digest = createHash('sha256').update(value).digest('hex').slice(0, 12);
      return `[${category}_${digest}]`;
    }
    case 'mask': {
      const chars = [...value];
      if (chars.length <= 4) return '*'.repeat(chars.length);
      return chars.slice(0, 2).join('') + '*'.repeat(chars.length - 4) + chars.slice(-2).join('');
    }
  }
}

/** Redact locally. Use 'code' in result to distinguish invalid input from a successful scan. */
export function scrubLocalText(input: ScrubInput): ScrubResult | ScrubError {
  const text = input?.text;
  if (typeof text !== 'string') return invalidText();
  const { mode = 'placeholder', stablePlaceholders = false, customPatterns } = input;
  if (!REDACTION_MODES.includes(mode)) {
    return { code: 'INVALID_INPUT', message: 'Expected placeholder, mask or hash mode.', retryable: false };
  }
  if (typeof stablePlaceholders !== 'boolean') {
    return { code: 'INVALID_INPUT', message: 'Expected stablePlaceholders to be a boolean.', retryable: false };
  }

  const findings = scan(text, customPatterns);
  if ('code' in findings) return findings;

  const reuse = mode === 'placeholder' && stablePlaceholders;
  const numbering = new Map<Category, { next: number; seen?: Map<string, number> }>();
  const output: string[] = [];
  let offset = 0;
  for (const { start, end, category } of findings) {
    const value = text.slice(start, end);
    let group = numbering.get(category);
    if (!group) {
      group = { next: 1 };
      if (reuse) group.seen = new Map();
      numbering.set(category, group);
    }
    let ordinal = group.seen?.get(value);
    if (ordinal === undefined) {
      ordinal = group.next++;
      group.seen?.set(value, ordinal);
    }
    output.push(text.slice(offset, start), replaceValue(value, category, ordinal, mode));
    offset = end;
  }
  output.push(text.slice(offset));
  return {
    redactedText: output.join(''),
    findingsCount: findings.length,
    categories: [...numbering.keys()],
    retryable: false,
  };
}
