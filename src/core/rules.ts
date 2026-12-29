export const CATEGORIES = Object.freeze(['EMAIL', 'PHONE', 'TOKEN', 'ID_CARD', 'CUSTOM'] as const);
export type Category = (typeof CATEGORIES)[number];

export interface Rule {
  category: Category;
  pattern: RegExp;
}

export interface InvalidPattern {
  code: 'INVALID_PATTERN';
  message: string;
  retryable: false;
}

// Try known national formats before the variable-length international fallback.
// A single alternation stops that fallback from consuming part of the next number.
const phoneFormats = [
  /(?:(?:\+|00)?86[ -]?)?1[3-9]\d[ -]?\d{4}[ -]?\d{4}/,
  /(?:\+?1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]?\d{3}[ .-]?\d{4}/,
  /\+[1-9](?:[ .-]?\d){6,14}/,
].map((format) => format.source).join('|');

// A compact number can be an order ID or a Unix timestamp. Check the field
// at the end of a phone match so formatted numbers and nearby phones still match.
const timestampKey = /(?:unix[ _-]?)?time[ _-]?stamp|unix[ _-]?time|ts|(?:created|updated)[ _-]?at/;
const orderKey = /order[ _-]?(?:id|no\.?|number)/;
const field = String.raw`(?<![\w-])(?:${timestampKey.source}|${orderKey.source})|时间戳|订单(?:号|编号|id)`;
const separator = /["']?(?:[ \t]*[:=：#][ \t]*|[ \t]+)["']?/;
const orderMarker = /(?<![\w-])order[ \t]*#[ \t]*|订单(?:号|编号)/;
const numericMetadata = String.raw`(?:(?:${field})${separator.source}|${orderMarker.source})\d{10,11}`;

/** Build a fresh set of built-in and optional custom rules for a local scan. */
export function compileRules(customPatterns: readonly string[] = []): Rule[] | InvalidPattern {
  if (!Array.isArray(customPatterns)) {
    return { code: 'INVALID_PATTERN', message: 'Expected an array of regular expressions.', retryable: false };
  }
  // Each call gets independent global regexes. A match never includes the field
  // name, surrounding quotes or the HTTP authorization scheme.
  const rules: Rule[] = [
    {
      category: 'EMAIL',
      pattern: /(?<![a-z0-9._%+-])[a-z0-9_%+-][a-z0-9._%+'-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![a-z0-9_-])/gi,
    },
    {
      category: 'ID_CARD',
      // Current 18-character and legacy 15-digit mainland Chinese IDs.
      pattern: /(?<!\d)[1-9]\d{5}(?:(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]|\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3})(?!\d)/g,
    },
    {
      category: 'TOKEN',
      pattern: /\b(?:sk[-_]|(?:ak|rk|pk)_(?:test|live)_|gh[pousr]_|github_pat_|glpat-|xox[baoprs]-|npm_|hf_)[\w-]{6,}/g,
    },
    {
      category: 'TOKEN',
      pattern: /(?<![\w-])(?:A(?:KIA|SIA)[A-Z0-9]{16}|AIza[\w-]{35})(?![\w-])/g,
    },
    {
      category: 'TOKEN',
      pattern: /(?<![\w-])eyJ[\w-]+\.[\w-]+\.[\w-]+/g,
    },
    {
      category: 'TOKEN',
      pattern: /(?=[\w~+/-])(?<=\bBearer[ \t]+)[\w.~+/-]*[\w~+/-]=*/gi,
    },
    {
      category: 'TOKEN',
      pattern: /(?=[\w~+/-])(?<=(?:\b|_)(?:(?:api|secret)[ _-]?key|(?:(?:api|access|auth|refresh|id)[ _-]?)?token)["']?[ \t]*[:=][ \t]*["']?)(?!Bearer[ \t])[\w.~+/-]*[\w~+/-]=*/gi,
    },
    {
      category: 'PHONE',
      pattern: new RegExp(String.raw`(?<!\d)(?:${phoneFormats})(?!\d)(?<!${numericMetadata})`, 'gi'),
    },
  ];

  for (const [index, source] of customPatterns.entries()) {
    try {
      if (typeof source !== 'string' || !source) throw new SyntaxError();
      rules.push({ category: 'CUSTOM', pattern: new RegExp(source, 'gu') });
    } catch {
      // V8's error contains the pattern itself, which might be confidential.
      return {
        code: 'INVALID_PATTERN',
        message: `customPatterns[${index}] is not a valid regular expression.`,
        retryable: false,
      };
    }
  }
  return rules;
}
