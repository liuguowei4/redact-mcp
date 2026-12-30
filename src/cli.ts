#!/usr/bin/env node
import process from 'node:process';
import { buffer } from 'node:stream/consumers';
import { parseArgs } from 'node:util';
import { REDACTION_MODES, scrubLocalText } from './index.js';

const help = `Usage: redact-mcp [options] [--] [text]
       redact-mcp --mcp

Read UTF-8 from stdin when text is omitted. Prefer stdin for sensitive data.

  --mode <mode>          placeholder (default), mask, or hash
  --stable-placeholders  Reuse placeholders for exact repeats within this input
  --pattern <regex>      Add a custom pattern (repeatable)
  --dry-run              Report counts and categories only
  --json                 Print machine-readable results
  --mcp                  Start the stdio MCP server
  -h, --help             Show this help
`;

function fail(code: string, message: string, json: boolean) {
  process.exitCode = 1;
  const error = { code, message, retryable: false };
  process.stderr.write((json ? JSON.stringify(error) : message) + '\n');
}

async function main(args: string[]) {
  let parsed;
  try {
    parsed = parseArgs({
      args,
      allowPositionals: true,
      options: {
        mode: { type: 'string' },
        'stable-placeholders': { type: 'boolean' },
        pattern: { type: 'string', multiple: true },
        'dry-run': { type: 'boolean' },
        json: { type: 'boolean' },
        mcp: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
      },
    });
  } catch {
    // Node's argument errors may quote a secret supplied on the command line.
    return fail('INVALID_ARGS', 'Invalid arguments. See --help.', args.includes('--json'));
  }

  const { values, positionals } = parsed;
  const json = values.json ?? false;
  if (values.mcp) {
    if (args.length !== 1) {
      return fail('INVALID_ARGS', 'Use --mcp on its own.', json);
    }
    await import('./mcp/server.js');
    return;
  }
  if (values.help || (args.length === 0 && process.stdin.isTTY)) {
    process.stdout.write(help);
    return;
  }

  const mode = REDACTION_MODES.find((item) => item === (values.mode ?? 'placeholder'));
  if (!mode) {
    return fail('INVALID_ARGS', 'Choose --mode placeholder, mask, or hash.', json);
  }
  const text = positionals.length > 0
    ? positionals.join(' ')
    : (await buffer(process.stdin)).toString('utf8');
  const result = scrubLocalText({
    text,
    mode,
    stablePlaceholders: values['stable-placeholders'],
    customPatterns: values.pattern ?? [],
  });
  if ('code' in result) {
    return fail(result.code, result.message, json);
  }

  const { findingsCount, categories, retryable } = result;
  if (json) {
    const data = values['dry-run'] ? { findingsCount, categories, retryable } : result;
    process.stdout.write(JSON.stringify(data) + '\n');
  } else if (values['dry-run']) {
    const details = categories.length ? ` (${categories.join(', ')})` : '';
    process.stdout.write(`Found ${findingsCount} ${findingsCount === 1 ? 'match' : 'matches'}${details}.\n`);
  } else {
    process.stdout.write(result.redactedText);
  }
}

const args = process.argv.slice(2);
await main(args).catch(() => {
  fail('CLI_ERROR', 'Could not complete the command.', args.includes('--json'));
});
