import { describe, expect, it } from 'vitest';
import { compileRules, scrubLocalText } from '../src/index.js';

describe('built-in rules', () => {
  it.each([
    ['alice+ops@example.co.uk', 'EMAIL'],
    ['13800138000', 'PHONE'],
    ['+8613800138000', 'PHONE'],
    ['+1 202-555-0123', 'PHONE'],
    ['+44 20 7946 0958', 'PHONE'],
    // Use a fictitious region code for both current and legacy ID formats.
    ['99999920000101001X', 'ID_CARD'],
    ['99999920000101001x', 'ID_CARD'],
    ['999999200001010012', 'ID_CARD'],
    ['999999990101001', 'ID_CARD'],
    ['sk-' + 'aB3d'.repeat(8), 'TOKEN'],
    ['sk_test_' + 'demo'.repeat(6), 'TOKEN'],
    ['ghp_' + 'Ab1'.repeat(12), 'TOKEN'],
    ['github_pat_' + 'fake'.repeat(6), 'TOKEN'],
    ['glpat-' + 'fake'.repeat(5), 'TOKEN'],
    ['xoxb-' + '12345-67890-example', 'TOKEN'],
    ['npm_' + 'demo'.repeat(9), 'TOKEN'],
    ['hf_' + 'demo'.repeat(8), 'TOKEN'],
    ['AIza' + 'Example'.repeat(5), 'TOKEN'],
    ['AKIA' + 'EXAMPLE123456789', 'TOKEN'],
    ['eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIn0.example', 'TOKEN'],
  ])('redacts %s as %s without consuming punctuation', (value, category) => {
    expect(scrubLocalText({ text: `（${value}），` })).toStrictEqual({
      redactedText: `（[${category}_1]），`,
      findingsCount: 1,
      categories: [category],
      retryable: false,
    });
  });

  it('keeps the authorization scheme and key name', () => {
    const text = 'Authorization: Bearer demoOpaqueCredential123456\napi_key=exampleValue12345678';
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: 'Authorization: Bearer [TOKEN_1]\napi_key=[TOKEN_2]',
      findingsCount: 2,
      categories: ['TOKEN'],
      retryable: false,
    });
  });

  it('redacts a phone number inside an email once as a complete address', () => {
    expect(scrubLocalText({ text: '13800138000@example.com' })).toStrictEqual({
      redactedText: '[EMAIL_1]',
      findingsCount: 1,
      categories: ['EMAIL'],
      retryable: false,
    });
  });

  it('keeps adjacent numbers separate and prioritizes labeled numeric credentials', () => {
    const text = '+1-202-555-0178 415-555-0123 Bearer 1234567890 DEMO_API_KEY=exampleSecret';
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: '[PHONE_1] [PHONE_2] Bearer [TOKEN_1] DEMO_API_KEY=[TOKEN_2]',
      findingsCount: 4,
      categories: ['PHONE', 'TOKEN'],
      retryable: false,
    });
  });

  it.each(['', ' \r\n\t', '📝 你好！', 'a@b, 12345, sk-demo, 2025-03-10'])(
    'preserves input without findings: %j',
    (text) => {
      expect(scrubLocalText({ text })).toStrictEqual({
        redactedText: text,
        findingsCount: 0,
        categories: [],
        retryable: false,
      });
    },
  );
});

describe('redaction modes', () => {
  it('numbers occurrences per category in text order and resets counters on each call', () => {
    const text = '电话：13800138000\r\na@example.com a@example.com 13912345678';
    const expected = {
      redactedText: '电话：[PHONE_1]\r\n[EMAIL_1] [EMAIL_2] [PHONE_2]',
      findingsCount: 4,
      categories: ['PHONE', 'EMAIL'],
      retryable: false,
    };
    expect(scrubLocalText({ text })).toStrictEqual(expected);
    expect(scrubLocalText({ text, mode: 'placeholder' })).toStrictEqual(expected);
  });

  it('masks the middle of long matches and hides short matches entirely', () => {
    expect(scrubLocalText({
      text: '13800138000 pin=1234',
      mode: 'mask',
      customPatterns: ['1234'],
    })).toStrictEqual({
      redactedText: '13*******00 pin=****',
      findingsCount: 2,
      categories: ['PHONE', 'CUSTOM'],
      retryable: false,
    });
  });

  it('uses the first 12 hex digits of SHA-256 and preserves equality in hash mode', () => {
    expect(scrubLocalText({
      text: 'alice@example.com bob@example.com alice@example.com',
      mode: 'hash',
    })).toStrictEqual({
      redactedText: '[EMAIL_ff8d9819fc0e] [EMAIL_5ff860bf1190] [EMAIL_ff8d9819fc0e]',
      findingsCount: 3,
      categories: ['EMAIL'],
      retryable: false,
    });
  });
});

describe('custom patterns and validation', () => {
  it('returns fresh regexes without sharing state between callers', () => {
    const first = compileRules(['private']);
    const second = compileRules();
    if ('code' in first || 'code' in second) throw new Error('Expected valid rules');
    expect(first.at(-1)?.category).toBe('CUSTOM');
    expect(second.some(rule => rule.category === 'CUSTOM')).toBe(false);
    expect(first[0]?.pattern).not.toBe(second[0]?.pattern);
  });

  it('applies multiple patterns to the original text only', () => {
    expect(scrubLocalText({
      text: 'case-42 a@example.com 机密  case-99',
      customPatterns: ['机密', 'case-\\d+', 'EMAIL_1'],
    })).toStrictEqual({
      redactedText: '[CUSTOM_1] [EMAIL_1] [CUSTOM_2]  [CUSTOM_3]',
      findingsCount: 4,
      categories: ['CUSTOM', 'EMAIL'],
      retryable: false,
    });
  });

  it('covers the union of overlapping matches without counting them twice', () => {
    expect(scrubLocalText({
      text: 'before abcdef after',
      customPatterns: ['cdef', 'abcd'],
    })).toStrictEqual({
      redactedText: 'before [CUSTOM_1] after',
      findingsCount: 1,
      categories: ['CUSTOM'],
      retryable: false,
    });
  });

  it('ignores zero-width matches while still redacting later matches', () => {
    expect(scrubLocalText({ text: '🔐 secret', customPatterns: ['(?=.)', 'secret'] }))
      .toStrictEqual({
        redactedText: '🔐 [CUSTOM_1]',
        findingsCount: 1,
        categories: ['CUSTOM'],
        retryable: false,
      });
  });

  it.each(['', '[private-pattern'])('returns a safe error for invalid pattern %j', (pattern) => {
    const result = scrubLocalText({ text: 'private-text', customPatterns: ['text', pattern] });
    expect(result).toStrictEqual({
      code: 'INVALID_PATTERN',
      message: expect.stringMatching(/\S/),
      retryable: false,
    });
    expect(JSON.stringify(result)).not.toContain('private-');
  });

  it.each([null, { text: 3 }, { text: 'hello', mode: 'unknown' }])(
    'validates untyped input at runtime: %j',
    (input) => {
      // Simulate callers from plain JavaScript.
      expect(scrubLocalText(input as unknown as Parameters<typeof scrubLocalText>[0]))
        .toStrictEqual({
          code: 'INVALID_INPUT',
          message: expect.stringMatching(/\S/),
          retryable: false,
        });
    },
  );
});
