# redact-mcp

[![npm version](https://img.shields.io/npm/v/redact-mcp?logo=npm&logoColor=white&color=CB3837)](https://www.npmjs.com/package/redact-mcp)
[![CI status](https://github.com/liuguowei4/redact-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/liuguowei4/redact-mcp/actions/workflows/ci.yml)
[![CodeQL status](https://github.com/liuguowei4/redact-mcp/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/liuguowei4/redact-mcp/actions/workflows/github-code-scanning/codeql)
[![Supported Node.js versions](https://img.shields.io/node/v/redact-mcp?label=Node.js&logo=nodedotjs&logoColor=white&color=338242)](https://nodejs.org/en/download)
[![MIT license](https://img.shields.io/npm/l/redact-mcp?label=License&color=007ec6)](./LICENSE)

[简体中文](./README.zh-CN.md) · ESM

Redact sensitive text on your machine with a CLI, a typed SDK or a stdio MCP server. All three use the same local rules.

| Before | After |
| --- | --- |
| `alice@example.com 13800138000 sk-demo-1234567890abcdef` | `[EMAIL_1] [PHONE_1] [TOKEN_1]` |

**Try a dry run with sample data.** This reports detections without printing any input or redacted text.

```sh
npx redact-mcp --dry-run --json "alice@example.com 13800138000 sk-demo-1234567890abcdef"
```

```json
{"findingsCount":3,"categories":["EMAIL","PHONE","TOKEN"],"retryable":false}
```

The `npx` examples use the published package. For a checkout, run `npm ci` and `npm run build`, then replace `npx redact-mcp` with `node dist/cli.js`. Installation and `npx` may contact npm. Scanning and redaction make no network requests.

## CLI quick reference

```sh
npx redact-mcp "Contact alice@example.com"
npx redact-mcp --mode mask "13800138000"
npx redact-mcp --mode hash --json "alice@example.com"
npx redact-mcp --pattern "CASE-[0-9]+" --pattern "REF-[0-9]+" "CASE-42 REF-9"
npx redact-mcp --help
```

Omit the text to read UTF-8 from stdin until EOF. For real data, prefer stdin to keep secrets out of shell history and process arguments. For example, in PowerShell 7 you can pipe a file into a local build.

```powershell
Get-Content -Raw -Encoding utf8 .\events.log | node dist/cli.js --dry-run --json
```

- By default stdout contains the redacted text. Use `--` before input that starts with a dash.
- `--json` prints the full SDK result. `--dry-run` limits either output format to a summary.
- `--stable-placeholders` [reuses a label for repeated values](#stable-placeholders) within one input.
- `--include-summary` adds [counts by category](#counts-by-category) to the result.
- `--pattern` adds a custom regex and can be repeated. Errors go to stderr with a nonzero exit code. Add `--json` for machine-readable errors.

### Exit codes for CI

By default, a successful run exits with `0` even when it finds sensitive data. Enable `--fail-on-findings` to distinguish findings from execution errors.

| Exit code | With `--fail-on-findings` |
| --- | --- |
| `0` | No matches |
| `1` | Invalid arguments, invalid regex or execution error |
| `2` | At least one match from a built-in rule or `--pattern` |

The flag changes only the exit code. Redaction, `--dry-run`, `--json` and `--include-summary` keep their usual output. Matches add no error message.

In CI, use `--dry-run` to keep input and redacted text out of logs. Try this PowerShell example with a local build. The npm release `0.2.0` does not support the flag.

```powershell
node dist/cli.js --fail-on-findings --dry-run --json "alice@example.com"
$LASTEXITCODE  # 2
```

## Modes and rules

| Mode | Result for `alice@example.com` | Behavior |
| --- | --- | --- |
| `placeholder` (default) | `[EMAIL_1]` | By default, numbers each occurrence separately within its category, starting at 1 on each call. |
| `mask` | `al*************om` | Keeps two characters at each end. Hides matches of four characters or fewer in full. |
| `hash` | `[EMAIL_ff8d9819fc0e]` | Uses the first 12 hex digits of SHA-256. Equal values produce equal labels. |

The built-in rules detect email addresses (`EMAIL`), Chinese mobile numbers and common North American and international formats (`PHONE`), 15- and 18-character Chinese resident IDs (`ID_CARD`), and common credentials (`TOKEN`). Examples include `sk-` keys, GitHub, GitLab, Slack, npm, Hugging Face, Stripe, AWS access key IDs, Google API keys, JWTs, Bearer tokens and labeled API key values.

The phone rule skips 10 or 11 consecutive digits immediately after a recognized timestamp or order label, such as `timestamp=1700000000` or `order_id=1234567890`. The same digits can still match a phone number without a label. Use a custom pattern if you also need to redact order IDs.

All rules scan the original text. Overlapping spans count once, using the category of the earliest match. Built-ins take priority over custom rules at the same position. `categories` lists distinct categories in first-seen order. To inspect the regexes or validate custom rules before scanning, call `compileRules(customPatterns)`.

Review the output before sharing. Patterns can miss secrets or match ordinary numbers. Masking reveals part of each value, and short unsalted hashes permit correlation and guessing.

### Passwords and database connections

The SDK, CLI and MCP server apply both rules by default. Each row shows a separate call in `placeholder` mode.

| Before | After |
| --- | --- |
| `{"password":"demo phrase","role":"reader"}` | `{"password":"[PASSWORD_1]","role":"reader"}` |
| `Server=db.test;Password=demo42;Database=shop` | `Server=db.test;Password=[PASSWORD_1];Database=shop` |
| `DATABASE_URL=postgresql://demo:fake@db.test/shop?sslmode=require` | `DATABASE_URL=[DATABASE_URL_1]` |

- `PASSWORD` replaces only the value assigned with `=`, `:` or `：` to a field such as `password`, `passwd`, `pwd`, `passphrase`, `DB_PASSWORD` or `密码`. It keeps the field name and quotes. Use quotes for values containing spaces, commas or semicolons. ODBC values such as `Pwd={demo;42}` also keep their braces.
- `DATABASE_URL` replaces the whole URI when it finds a password in the login, query or JDBC properties. Examples include `redis://:demo@cache.test/0` and `jdbc:mysql://db.test/shop?password=demo42`. Supported schemes include PostgreSQL (`postgres`, `postgresql`), MySQL, MariaDB, MongoDB (including `mongodb+srv`), Redis (including `rediss`) and SQL Server (`mssql`, `sqlserver`).

The rules skip common references like `password=${DB_PASSWORD}` and working directories like `PWD=/home/demo`. A database address without credentials or an ordinary HTTP(S) URL does not trigger `DATABASE_URL` on its own. Other rules still apply inside it. Review unusual formats and unquoted values before sharing.

### Stable placeholders

To follow the same person across a conversation, pass the whole transcript in one call. Try this example with a local build.

```sh
node dist/cli.js --stable-placeholders "alice@example.com bob@example.com alice@example.com"
```

| Setting | Output |
| --- | --- |
| Default | `[EMAIL_1] [EMAIL_2] [EMAIL_3]` |
| Stable placeholders | `[EMAIL_1] [EMAIL_2] [EMAIL_1]` |

In the SDK, call `scrubLocalText({ text, stablePlaceholders: true })`. In MCP, include `"stablePlaceholders": true` in the arguments to `redact_text`. This optional boolean defaults to `false` and only affects `placeholder` mode. Both `mask` and `hash` ignore it.

Each category numbers distinct values in order of first appearance. Matches must be identical, including case and formatting. The mapping lasts only for that call. `findingsCount` counts every occurrence, so both examples report 3.

### Counts by category

Use `--include-summary` to see how many times each category occurs. Run this example with a local build. Version `0.2.0` on npm does not support this option.

```sh
node dist/cli.js --dry-run --json --include-summary "alice@example.com 13800138000 alice@example.com"
```

```json
{"findingsCount":3,"categories":["EMAIL","PHONE"],"categoryCounts":{"EMAIL":2,"PHONE":1},"retryable":false}
```

By default (`false`), results omit `categoryCounts`. When enabled, `categoryCounts` lists only matched categories in first-seen order and is `{}` for no matches. Overlapping spans count once. Repeated values count each time, even with stable placeholders. The counts add up to `findingsCount`.

Both CLI JSON modes and MCP `structuredContent` include the counts when enabled. A plain dry run prints `Found 3 matches (EMAIL=2, PHONE=1).` to stdout. Plain redaction writes `Redacted 3 matches (EMAIL=2, PHONE=1).` to stderr, keeping stdout for the redacted text. MCP text summaries use the same format.

## TypeScript SDK

Install with `npm install redact-mcp`. The ESM entry point exports synchronous functions and their TypeScript types. The core uses only Node.js built-ins.

### `scrubLocalText`

```ts
import { scrubLocalText, type ScrubInput } from 'redact-mcp';

const input: ScrubInput = {
  text: 'CASE-42 assigned to alice@example.com',
  mode: 'placeholder',
  customPatterns: ['CASE-\\d+'],
};

const result = scrubLocalText(input);
if ('code' in result) {
  console.error(result.code, result.message);
} else {
  console.log(result.redactedText); // [CUSTOM_1] assigned to [EMAIL_1]
}
```

By default, success returns `{ redactedText, findingsCount, categories, retryable: false }`.

### `scanLocalText`

Use `scanLocalText` to count matches without generating redacted text. The npm release `0.2.0` does not export this function. To try the local build, run `npm run build` and save the example as `scan.mjs` in the repository root. Run `node scan.mjs` there to import the local package by name.

```js
import { scanLocalText } from 'redact-mcp';

const result = scanLocalText({
  text: 'Contact alice@example.com about CASE-42',
  customPatterns: ['CASE-\\d+'],
});

if ('code' in result) {
  console.error(result.code, result.message);
} else {
  console.log(result); // { findingsCount: 2, categories: ['EMAIL', 'CUSTOM'] }
}
```

`ScanInput` requires `text` and accepts optional `customPatterns` and `includeSummary`. By default, a successful `ScanResult` contains only `findingsCount` and `categories`. It always omits the input, matched values and redacted text.

Both SDK functions accept `includeSummary: true` to add [`categoryCounts`](#counts-by-category) to successful results, for example `scanLocalText({ text, includeSummary: true })`. The exported `CategoryCounts` type is `Partial<Record<Category, number>>`. After checking for errors, use `result.categoryCounts?.EMAIL ?? 0` to read the email count.

### Errors and custom patterns

Both functions return `{ code, message, retryable: false }` for invalid input (`INVALID_INPUT`) or a malformed pattern (`INVALID_PATTERN`). Use `'code' in result` to identify a `ScanError` or `ScrubError`. Error messages omit the submitted text and regex source.

Supply trusted JavaScript regex sources without delimiters. They run globally in Unicode mode (`gu`) and produce `CUSTOM` findings. Empty patterns are invalid and zero-width matches are ignored. Native regex execution has no timeout, so avoid expressions with excessive backtracking.

## MCP configuration

Add this entry to a client that supports `mcpServers`. For offline use or to try features before they reach npm, run `npm run build` locally and use `"command": "node"` and `"args": ["C:/path/to/redact-mcp/dist/server.js"]`, adjusted to your absolute path.

```json
{
  "mcpServers": {
    "redact-mcp": {
      "command": "npx",
      "args": ["-y", "redact-mcp", "--mcp"]
    }
  }
}
```

Add `"includeSummary": true` to the arguments of either `redact_text` or `scan_text` to get [counts by category](#counts-by-category).

### `redact_text`

Call `redact_text` with the same fields as `scrubLocalText`. It returns a text summary in `content` and the full SDK result in `structuredContent`.

```json
{"text":"Contact alice@example.com about CASE-42","mode":"placeholder","customPatterns":["CASE-\\d+"]}
```

### `scan_text`

Use `scan_text` for statistics only. It accepts the same fields as `scanLocalText`.

```json
{"text":"Contact alice@example.com about CASE-42","customPatterns":["CASE-\\d+"]}
```

The response contains only a statistical summary. It omits the original text, matched values and redacted text.

```json
{
  "content": [{"type":"text","text":"Found 2 matches (EMAIL, CUSTOM)."}],
  "structuredContent": {"findingsCount":2,"categories":["EMAIL","CUSTOM"]}
}
```

Both tools set `isError: true` for business errors. An invalid regex produces a JSON string in `content[0].text` with `code` set to `INVALID_PATTERN`, a `message` and `retryable: false`. It omits the input text and regex source.

The server reserves stdout for MCP. The calling client sees the original input even for `scan_text`, so use a trusted local client for sensitive data.

## Development and releases

```sh
npm ci
npm test
npm run build
node dist/cli.js --dry-run --json "alice@example.com 13800138000 sk-demo-1234567890abcdef"
```

The build type-checks the sources and tests, then writes ESM and `dist/index.d.ts`. Before releasing, configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) for the public GitHub repository and `release.yml`. A pushed `v*` tag triggers tests, a build, public npm publication with provenance and a GitHub Release. Match the tag to the version in `package.json`.

[MIT license](./LICENSE)
