import { describe, expect, expectTypeOf, it } from 'vitest';
import {
  scanLocalText,
  scrubLocalText,
  type Category,
  type CategoryCounts,
  type ScanError,
  type ScanInput,
  type ScanResult,
} from '../src/index.js';

describe('scanLocalText SDK', () => {
  it('exposes only the count and categories by default', () => {
    expectTypeOf<keyof ScanInput>().toEqualTypeOf<'text' | 'customPatterns' | 'includeSummary'>();
    expectTypeOf<CategoryCounts>().toEqualTypeOf<Partial<Record<Category, number>>>();
    expectTypeOf<ScanResult>().toEqualTypeOf<{
      findingsCount: number; categories: Category[]; categoryCounts?: CategoryCounts;
    }>();
    const input: ScanInput = {
      text: 'Private note: alice@example.com CASE-42',
      customPatterns: Object.freeze(['CASE-\\d+']),
    };
    const result = scanLocalText(input);
    expectTypeOf(result).toEqualTypeOf<ScanResult | ScanError>();
    expect(result).toStrictEqual({ findingsCount: 2, categories: ['EMAIL', 'CUSTOM'] });
  });

  it.each(['', ' \t\r\n', '普通文本', 'order_id=1234567890 timestamp=1700000000'])(
    'returns an empty summary for %j',
    (text) => {
      expect(scanLocalText({ text })).toStrictEqual({ findingsCount: 0, categories: [] });
    },
  );

  it('counts repeated values and merges overlapping matches just like redaction', () => {
    const input = {
      text: 'password=demo42 postgres://u:fake@db.test/app 13800138000@example.com ' +
        'password=demo42 13800138000 Bearer demoToken 99999920000101001X CASE-42',
      customPatterns: ['demo42', 'fake@db\\.test', 'CASE-\\d+', '(?=Bearer)'],
    };
    const summary = scanLocalText(input);
    expect(summary).toStrictEqual({
      findingsCount: 8,
      categories: ['PASSWORD', 'DATABASE_URL', 'EMAIL', 'PHONE', 'TOKEN', 'ID_CARD', 'CUSTOM'],
    });
    const detailed = scanLocalText({ ...input, includeSummary: true });
    expect(detailed).toStrictEqual({
      ...summary,
      categoryCounts: { PASSWORD: 2, DATABASE_URL: 1, EMAIL: 1, PHONE: 1, TOKEN: 1, ID_CARD: 1, CUSTOM: 1 },
    });
    if ('code' in detailed || !detailed.categoryCounts) throw new Error('Missing counts');
    expect(Object.keys(detailed.categoryCounts)).toStrictEqual(detailed.categories);
    expect(Object.values(detailed.categoryCounts).reduce((sum, count) => sum + count, 0))
      .toBe(detailed.findingsCount);
    const redaction = scrubLocalText({ ...input, stablePlaceholders: true });
    if ('code' in redaction) throw new Error('Expected successful redaction');
    expect(summary).toStrictEqual({
      findingsCount: redaction.findingsCount,
      categories: redaction.categories,
    });
  });

  it('isolates custom patterns and merges overlapping spans within each call', () => {
    const text = '🔐 abcdef';
    expect(scanLocalText({ text, customPatterns: ['cdef', 'abcd', '(?=.)'] }))
      .toStrictEqual({ findingsCount: 1, categories: ['CUSTOM'] });
    expect(scanLocalText({ text })).toStrictEqual({ findingsCount: 0, categories: [] });
  });

  it.each([
    undefined, null, {}, { text: 123 }, { text: ['private-text'] },
    { text: 'private-text', customPatterns: 'private-pattern' },
    { text: 'private-text', customPatterns: [42] },
  ])('returns a safe error for malformed JavaScript input (%#)', (input) => {
    const result = scanLocalText(input as unknown as ScanInput);
    expect(result).toStrictEqual({
      code: 'INVALID_INPUT', message: expect.stringMatching(/\S/), retryable: false,
    });
    expect(JSON.stringify(result)).not.toContain('private-');
  });

  it.each(['', '[private-pattern'])('omits text and regex source for an invalid pattern (%#)', (pattern) => {
    const result = scanLocalText({ text: 'private-text', customPatterns: ['text', pattern] });
    expect(result).toStrictEqual({
      code: 'INVALID_PATTERN', message: expect.stringContaining('customPatterns[1]'), retryable: false,
    });
    expect(JSON.stringify(result)).not.toContain('private-');
  });
});

describe('includeSummary in both SDK functions', () => {
  const text = 'private 13800138000 alice@example.com alice@example.com CASE-7 CASE-8';
  const input = { text, customPatterns: ['CASE-\\d+', 'alice', '(?=private)'] };

  it.each([scanLocalText, scrubLocalText])('%s omits counts unless requested', (run) => {
    const defaults = run(input);
    expect(defaults).not.toHaveProperty('categoryCounts');
    expect(run({ ...input, includeSummary: false })).toStrictEqual(defaults);
    expect(run({ ...input, includeSummary: true })).toStrictEqual({
      ...defaults, categoryCounts: { PHONE: 1, EMAIL: 2, CUSTOM: 2 },
    });
    expect(run({ text: 'private CASE-7', includeSummary: true })).toStrictEqual({
      ...run({ text: 'private CASE-7' }), categoryCounts: {},
    });
  });

  it.each(['placeholder', 'mask', 'hash'] as const)('preserves %s output and counts occurrences', (mode) => {
    const options = { ...input, mode, stablePlaceholders: true };
    const result = scrubLocalText({ ...options, includeSummary: true });
    expect(result).toStrictEqual({
      ...scrubLocalText(options),
      findingsCount: 5, categories: ['PHONE', 'EMAIL', 'CUSTOM'],
      categoryCounts: { PHONE: 1, EMAIL: 2, CUSTOM: 2 },
    });
  });

  it('counts a chain of overlapping patterns once and ignores zero-width matches', () => {
    expect(scanLocalText({
      text: 'abcdef abcdef',
      includeSummary: true,
      customPatterns: ['abc', 'cde', 'ef', '(?=.)'],
    })).toStrictEqual({ findingsCount: 2, categories: ['CUSTOM'], categoryCounts: { CUSTOM: 2 } });
  });

  it.each([scanLocalText, scrubLocalText])('%s returns safe errors without partial counts', (run) => {
    for (const includeSummary of [null, 1, 'private-value']) {
      const args = { text, includeSummary } as unknown as ScanInput;
      expect(run(args)).toStrictEqual({
        code: 'INVALID_INPUT', message: 'Expected includeSummary to be a boolean.', retryable: false,
      });
    }
    const error = run({ text, includeSummary: true, customPatterns: ['[private-pattern'] });
    expect(error).toStrictEqual({
      code: 'INVALID_PATTERN', message: expect.stringMatching(/\S/), retryable: false,
    });
    expect(JSON.stringify(error)).not.toContain('private');
  });
});
