import { createHash } from 'node:crypto';
import { compileRules, type Category, type InvalidPattern } from './rules.js';

export const REDACTION_MODES = Object.freeze(['placeholder', 'mask', 'hash'] as const);
export type RedactionMode = (typeof REDACTION_MODES)[number];

export interface ScrubInput {
  text: string;
  mode?: RedactionMode | undefined;
  /** Reuse a placeholder for exact repeats in the same category and call. Defaults to false. */
  stablePlaceholders?: boolean | undefined;
  /** Include counts for each detected category. Defaults to false. */
  includeSummary?: boolean | undefined;
  /** Trusted JavaScript regex sources, matched globally in Unicode mode. */
  customPatterns?: readonly string[] | undefined;
}

/** Occurrence counts after merging overlaps. Absent categories have no entry. */
export type CategoryCounts = Partial<Record<Category, number>>;

export type ScrubResult = {
  redactedText: string;
  findingsCount: number;
  categories: Category[];
  categoryCounts?: CategoryCounts;
  retryable: false;
};

export type ScrubError = InvalidPattern | {
  code: 'INVALID_INPUT';
  message: string;
  retryable: false;
};

export type ScanInput = Pick<ScrubInput, 'text' | 'customPatterns' | 'includeSummary'>;
export type ScanResult = Pick<ScrubResult, 'findingsCount' | 'categories' | 'categoryCounts'>;
export type ScanError = ScrubError;

interface Finding {
  start: number;
  end: number;
  category: Category;
}

function invalidText(): ScanError {
  return { code: 'INVALID_INPUT', message: 'Expected text to be a string.', retryable: false };
}

function scan(
  text: string,
  customPatterns: readonly string[] = [],
  includeSummary = false,
): { findings: Finding[]; summary: ScanResult } | ScanError {
  if (typeof includeSummary !== 'boolean') {
    return { code: 'INVALID_INPUT', message: 'Expected includeSummary to be a boolean.', retryable: false };
  }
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
  const categories = new Set<Category>();
  const counts: CategoryCounts | undefined = includeSummary ? {} : undefined;
  for (const finding of findings) {
    const previous = merged.at(-1);
    if (previous && finding.start < previous.end) {
      previous.end = Math.max(previous.end, finding.end);
      continue;
    }
    // Only a new span counts. Reusing a placeholder later never changes this total.
    merged.push(finding);
    const { category } = finding;
    categories.add(category);
    if (counts) counts[category] = (counts[category] ?? 0) + 1;
  }
  const summary: ScanResult = { findingsCount: merged.length, categories: [...categories] };
  if (counts) summary.categoryCounts = counts;
  return { findings: merged, summary };
}

/**
 * Count matches locally and list distinct categories in first-seen order.
 * No replacement text is constructed. Use 'code' in result to detect errors.
 */
export function scanLocalText(input: ScanInput): ScanResult | ScanError {
  const text = input?.text;
  if (typeof text !== 'string') return invalidText();
  const result = scan(text, input.customPatterns, input.includeSummary);
  return 'code' in result ? result : result.summary;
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
  const { mode = 'placeholder', stablePlaceholders = false, customPatterns, includeSummary } = input;
  if (!REDACTION_MODES.includes(mode)) {
    return { code: 'INVALID_INPUT', message: 'Expected placeholder, mask or hash mode.', retryable: false };
  }
  if (typeof stablePlaceholders !== 'boolean') {
    return { code: 'INVALID_INPUT', message: 'Expected stablePlaceholders to be a boolean.', retryable: false };
  }

  const result = scan(text, customPatterns, includeSummary);
  if ('code' in result) return result;
  const { findings, summary } = result;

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
    ...summary,
    retryable: false,
  };
}
