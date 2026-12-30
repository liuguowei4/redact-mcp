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

describe('phone numbers in logs and order data', () => {
  it.each([
    'timestamp=1700000000 order_id=1234567890',
    '{"timestamp":1700000000,"orderId":"2025550123"}',
    "TS = '1700000000' ORDER_NO: 12345678901",
    'unix_timestamp=1700000000.123&order-number=2025550123',
    'created_at=1700000000 updatedAt=1700000123',
    'Order #1234567890 / Order No. 1234567890 / 订单号1234567890',
    '时间戳：1700000000，订单号：1234567890',
    '订单编号 1234567890 订单ID=13800138000',
    'timestamp=1700000000000 order_id=12345678901234567890',
  ])('keeps numeric metadata intact in %s', (text) => {
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: text, findingsCount: 0, categories: [], retryable: false,
    });
  });

  it('only skips the labeled occurrence and numbers actual phones consecutively', () => {
    const text = 'timestamp=1700000000 order_id=2025550123 phone=2025550123 13800138000';
    expect(scrubLocalText({ text })).toStrictEqual({
      redactedText: 'timestamp=1700000000 order_id=2025550123 phone=[PHONE_1] [PHONE_2]',
      findingsCount: 2, categories: ['PHONE'], retryable: false,
    });
  });

  it.each([
    ['', '2025550123'],
    ['mobile=', '13800138000'],
    ['phone=', '12025550123'],
    ['not_order_id=', '4155550123'],
    ['contact-order-id=', '2025550123'],
    ['order_id_phone=', '2025550123'],
    ['timestamp=\r\n', '4155550123'],
    ['orderId: ', '(202) 555-0123'],
    ['order_id=', '415-555-0123'],
    ['timestamp=', '+1 202-555-0123'],
    ['订单号：', '+86 138 0013 8000'],
    ['ts=', '+44 20 7946 0958'],
  ])('still detects %s%s as a phone', (prefix, phone) => {
    expect(scrubLocalText({ text: prefix + phone })).toStrictEqual({
      redactedText: prefix + '[PHONE_1]', findingsCount: 1, categories: ['PHONE'], retryable: false,
    });
  });

  it.each(['mask', 'hash'] as const)('applies the same field boundaries in %s mode', (mode) => {
    const prefix = 'timestamp=1700000000 orderId=13800138000 phone=';
    const phone = scrubLocalText({ text: '13800138000', mode });
    if ('code' in phone) throw new Error('Expected valid phone input');
    expect(scrubLocalText({ text: prefix + '13800138000', mode })).toStrictEqual({
      redactedText: prefix + phone.redactedText, findingsCount: 1, categories: ['PHONE'], retryable: false,
    });
  });

  it('keeps other detectors and explicit custom patterns active on the same digits', () => {
    const text = 'order_id=1234567890@example.com token=1234567890 timestamp=1700000000';
    expect(scrubLocalText({ text, customPatterns: ['1700000000'] })).toStrictEqual({
      redactedText: 'order_id=[EMAIL_1] token=[TOKEN_1] timestamp=[CUSTOM_1]',
      findingsCount: 3, categories: ['EMAIL', 'TOKEN', 'CUSTOM'], retryable: false,
    });
  });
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
    expect(scrubLocalText({ text, stablePlaceholders: false })).toStrictEqual(expected);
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

describe('stable placeholders', () => {
  it('numbers distinct values in order, counts occurrences and resets on the next call', () => {
    const first = 'a@example.com a@example.com\r\nb@example.com a@example.com c@example.com';
    expect(scrubLocalText({ text: first, stablePlaceholders: true })).toStrictEqual({
      redactedText: '[EMAIL_1] [EMAIL_1]\r\n[EMAIL_2] [EMAIL_1] [EMAIL_3]',
      findingsCount: 5, categories: ['EMAIL'], retryable: false,
    });
    expect(scrubLocalText({ text: 'c@example.com', stablePlaceholders: true })).toStrictEqual({
      redactedText: '[EMAIL_1]', findingsCount: 1, categories: ['EMAIL'], retryable: false,
    });
  });

  it('keeps separate numbering for the same digits in different categories', () => {
    const text = '13912345678 token=13800138000 13800138000 Bearer 13800138000 13912345678';
    expect(scrubLocalText({ text, mode: 'placeholder', stablePlaceholders: true })).toStrictEqual({
      redactedText: '[PHONE_1] token=[TOKEN_1] [PHONE_2] Bearer [TOKEN_1] [PHONE_1]',
      findingsCount: 5, categories: ['PHONE', 'TOKEN'], retryable: false,
    });
  });

  it('compares the exact text including case and number formatting', () => {
    const text = 'A@example.com a@example.com A@example.com 13800138000 138-0013-8000 13800138000';
    expect(scrubLocalText({ text, stablePlaceholders: true })).toStrictEqual({
      redactedText: '[EMAIL_1] [EMAIL_2] [EMAIL_1] [PHONE_1] [PHONE_2] [PHONE_1]',
      findingsCount: 6, categories: ['EMAIL', 'PHONE'], retryable: false,
    });
  });

  it('compares complete spans after merging overlapping custom matches', () => {
    expect(scrubLocalText({
      text: 'abcdef abcxyz abcdef',
      customPatterns: ['abc', 'cdef', 'cxyz'],
      stablePlaceholders: true,
    })).toStrictEqual({
      redactedText: '[CUSTOM_1] [CUSTOM_2] [CUSTOM_1]',
      findingsCount: 3, categories: ['CUSTOM'], retryable: false,
    });
  });

  it.each(['mask', 'hash'] as const)('leaves %s mode unchanged', (mode) => {
    const text = 'alice@example.com alice@example.com';
    expect(scrubLocalText({ text, mode, stablePlaceholders: true }))
      .toStrictEqual(scrubLocalText({ text, mode }));
  });

  it('rejects invalid option types without echoing the value', () => {
    const input = { text: 'a@example.com', stablePlaceholders: 'private-value' };
    expect(scrubLocalText(input as unknown as Parameters<typeof scrubLocalText>[0])).toStrictEqual({
      code: 'INVALID_INPUT', message: 'Expected stablePlaceholders to be a boolean.', retryable: false,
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
