export const CATEGORIES = Object.freeze([
  'EMAIL', 'PHONE', 'TOKEN', 'ID_CARD', 'CUSTOM', 'PASSWORD', 'DATABASE_URL',
] as const);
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

// Match the value only, so password fields with different names or quoting
// share a stable placeholder. Keep quoted escapes and spaces inside the value.
const passwordKey = /(?:(?<![a-z0-9])(?:(?:pg|db|user|old|new|current|confirm)?password|passwd|passphrase|pwd)|密码)["'”’]?[ \t]*/;
const passwordReference = /(?:\*{3,}|\$\{[\w.-]+\}|process\.env\.\w+|\[(?:redacted|password_(?:\d+|[a-f0-9]{12}))\]|<redacted>)/;
// Skip a shell's PWD=/home/... but keep ;Pwd=/... in a connection string.
const notDirectory = /(?!(?<=(?:^|(?<!;[ \t]*)\s)pwd=["']?)(?:[a-z]:)?[\\/])/;
const barePassword = /(?:[^\s"'&,;，；。、“”‘’<>]|&(?![\w.-]+=))+/;
// In ODBC and JDBC properties, braces can enclose semicolons and }} escapes a literal }.
const bracedContents = /(?:[^}\r\n]|\}\})+/;

function passwordRules(): Rule[] {
  const start = (quote: string) => String.raw`(?<=${passwordKey.source}[:=：][ \t]*${quote})${notDirectory.source}`;
  const quoted = (open: string, contents: RegExp, close = open): Rule => ({
    category: 'PASSWORD',
    pattern: new RegExp(
      String.raw`${start(open)}(?!${passwordReference.source}${close})${contents.source}(?=${close})`, 'gi',
    ),
  });
  return [
    quoted('"', /(?:[^"\\\r\n]|\\[^\r\n]|"")+/),
    quoted("'", /(?:[^'\\\r\n]|\\[^\r\n]|'')+/),
    quoted('“', /[^”\r\n]+/, '”'),
    quoted('‘', /[^’\r\n]+/, '’'),
    {
      category: 'PASSWORD',
      pattern: new RegExp(
        String.raw`(?<=${passwordKey.source}=[ \t]*\{)(?!${passwordReference.source}\})${bracedContents.source}(?=\})`, 'gi',
      ),
    },
    {
      category: 'PASSWORD',
      pattern: new RegExp(
        String.raw`(?=[^\s="'\[\]{}>])${start('')}` +
        String.raw`(?!(?<=:[ \t]*)(?:string|str)(?=[ \t]*[;,\r\n}]))` +
        String.raw`(?!(?:${passwordReference.source}|null|true|false)(?=$|[\s,;&}\]]))` +
        barePassword.source,
        'gi',
      ),
    },
  ];
}

// A scheme and host alone are common in docs and local development. Require
// a password in userinfo (including Redis's empty username) or in the options.
const databaseScheme = /(?<![\w+.-])(?:jdbc:)?(?:(?:postgres(?:ql)?|mysql|mariadb|mssql)(?:\+[a-z]\w*)?|mongodb(?:\+srv)?|rediss?|sqlserver):\/\//;
const databaseUser = /[^\s"'@:\/?#,;<>]+/;
const databaseLogin = String.raw`(?:${databaseUser.source})?:(?!${passwordReference.source}@)[^\s"'/?<>]+@`;
const databaseHost = /(?:\[[a-f0-9:.]+\]|[\w-]+(?:\.[\w-]+)*)(?::\d+)?/;
const databaseHosts = String.raw`${databaseHost.source}(?:,${databaseHost.source}(?![\w.:=-]))*`;
const databaseTail = /[^\s"'`<>(),;，。；、！？（）{}\[\]]*/;
const databasePath = String.raw`(?:[/?#]${databaseTail.source}(?<!\.))?`;
const passwordOption = String.raw`(?:password|passwd|pwd)=(?!${passwordReference.source}(?:$|[\s"'&;#,]))[^\s"'&;#,<>]`;
// A semicolon normally ends the URI. JDBC properties such as
// ;user=demo;password=fake;encrypt=true form a separate option syntax.
const properties = String.raw`(?:;[\w.-]+=(?:\{${bracedContents.source}\}|${databaseTail.source}))*`;
const databaseUrl = databaseScheme.source + '(?:' + [
  String.raw`${databaseLogin}${databaseHosts}${databasePath}`,
  String.raw`(?:${databaseUser.source}@)?${databaseHosts}(?=[/?])(?=${databaseTail.source}[?&]${passwordOption})${databasePath}`,
  String.raw`${databaseHosts}(?=${properties};${passwordOption})${properties}`,
].join('|') + ')';

/** Build a fresh set of built-in and optional custom rules for a local scan. */
export function compileRules(customPatterns: readonly string[] = []): Rule[] | InvalidPattern {
  if (!Array.isArray(customPatterns)) {
    return { code: 'INVALID_PATTERN', message: 'Expected an array of regular expressions.', retryable: false };
  }
  // Each call gets independent global regexes. On equal starts, prefer the
  // whole credential to a token, email or phone that happens to be its value.
  const rules: Rule[] = [
    { category: 'DATABASE_URL', pattern: new RegExp(databaseUrl, 'gi') },
    ...passwordRules(),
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
