import { describe, expect, expectTypeOf, it } from 'vitest';
import {
  scanLocalText,
  scrubLocalText,
  type Category,
  type ScanError,
  type ScanInput,
  type ScanResult,
} from '../src/index.js';

describe('scanLocalText SDK', () => {
  it('exposes only the count and categories on success', () => {
    expectTypeOf<keyof ScanInput>().toEqualTypeOf<'text' | 'customPatterns'>();
    expectTypeOf<ScanResult>().toEqualTypeOf<{ findingsCount: number; categories: Category[] }>();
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
