#!/usr/bin/env node
import process from 'node:process';
import { buffer } from 'node:stream/consumers';
import { parseArgs } from 'node:util';
import { formatSummary } from './format-summary.js';
import { REDACTION_MODES, scanLocalText, scrubLocalText, type ScanResult, type ScrubResult } from './index.js';

const help = `Usage: redact-mcp [options] [--] [text]
       redact-mcp --mcp

Read UTF-8 from stdin when text is omitted. Prefer stdin for sensitive data.

  --mode <mode>          placeholder (default), mask, or hash
  --stable-placeholders  Reuse placeholders for exact repeats within this input
  --include-summary      Include counts by category (stderr for plain redaction)
  --pattern <regex>      Add a custom pattern (repeatable)
  --dry-run              Report counts and categories only
  --fail-on-findings     Exit 2 on matches, 0 on no matches, 1 on errors
  --json                 Print machine-readable results
  --mcp                  Start the stdio MCP server
  -h, --help             Show this help
`;

function fail(code: string, message: string, json: boolean) {
  process.exitCode = 1;
  const error = { code, message, retryable: false };
  process.stderr.write((json ? JSON.stringify(error) : message) + '\n');
}

function writeResult(result: ScanResult | ScrubResult, json: boolean) {
  if (!('redactedText' in result)) {
    const output = json ? JSON.stringify({ ...result, retryable: false }) : formatSummary('Found', result);
    process.stdout.write(output + '\n');
  } else if (json) {
    process.stdout.write(JSON.stringify(result) + '\n');
  } else {
    process.stdout.write(result.redactedText);
    if (result.categoryCounts) process.stderr.write(formatSummary('Redacted', result) + '\n');
  }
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
        'include-summary': { type: 'boolean' },
        pattern: { type: 'string', multiple: true },
        'dry-run': { type: 'boolean' },
        'fail-on-findings': { type: 'boolean' },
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
  const input = {
    text,
    customPatterns: values.pattern ?? [],
    includeSummary: values['include-summary'],
  };
  const result = values['dry-run']
    ? scanLocalText(input)
    : scrubLocalText({ ...input, mode, stablePlaceholders: values['stable-placeholders'] });
  if ('code' in result) return fail(result.code, result.message, json);

  writeResult(result, json);
  // Let stdout and stderr drain before the process exits.
  if (values['fail-on-findings'] && result.findingsCount > 0) process.exitCode = 2;
}

const args = process.argv.slice(2);
await main(args).catch(() => {
  fail('CLI_ERROR', 'Could not complete the command.', args.includes('--json'));
});
