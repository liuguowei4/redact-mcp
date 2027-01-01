import { Readable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';

// Exercise the real entry point before dist/ exists, without touching the test process.
async function run(args: string[], chunks: Iterable<Buffer> = []) {
  let stdout = '';
  let stderr = '';
  const runtime = {
    argv: ['node', 'cli.js', ...args],
    stdin: Readable.from(chunks),
    stdout: { write(value: string) { stdout += value; } },
    stderr: { write(value: string) { stderr += value; } },
    exitCode: 0,
  };
  vi.doMock('node:process', () => ({ default: runtime }));
  await import('../src/cli.js');
  return { stdout, stderr, exitCode: runtime.exitCode };
}

afterEach(() => {
  vi.doUnmock('node:process');
  vi.resetModules();
});

describe('CLI', () => {
  it('preserves Unicode split across chunks, CRLFs, and missing final newlines', async () => {
    const input = Buffer.from('你好\r\n13800138000\r\n終');
    const result = await run(['--mode', 'mask'], [input.subarray(0, 1), input.subarray(1)]);
    expect(result).toEqual({ stdout: '你好\r\n13*******00\r\n終', stderr: '', exitCode: 0 });
  });

  it('uses positional text after -- and accepts multiple patterns', async () => {
    const result = await run(['--json', '--pattern', 'abc', '--pattern', 'xyz', '--', '-abc xyz']);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toEqual({
      redactedText: '-[CUSTOM_1] [CUSTOM_2]',
      findingsCount: 2,
      categories: ['CUSTOM'],
      retryable: false,
    });
  });

  it('numbers repeated values separately by default', async () => {
    expect(await run(['a@example.com a@example.com'])).toEqual({
      stdout: '[EMAIL_1] [EMAIL_2]', stderr: '', exitCode: 0,
    });
  });

  it('reuses placeholders across stdin chunks and lines when requested', async () => {
    const result = await run(['--stable-placeholders', '--pattern', 'CASE-\\d+', '--json'], [
      Buffer.from('CASE-7 a@example.com\r\nCA'),
      Buffer.from('SE-7 a@example.com CASE-8'),
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toStrictEqual({
      redactedText: '[CUSTOM_1] [EMAIL_1]\r\n[CUSTOM_1] [EMAIL_1] [CUSTOM_2]',
      findingsCount: 5, categories: ['CUSTOM', 'EMAIL'], retryable: false,
    });
  });

  it('counts every occurrence without returning text in a stable dry run', async () => {
    const result = await run(['--stable-placeholders', '--dry-run', '--json', 'a@example.com a@example.com']);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toStrictEqual({
      findingsCount: 2, categories: ['EMAIL'], retryable: false,
    });
  });

  it('reports password and database URL findings without echoing credentials in a dry run', async () => {
    const result = await run(['--dry-run', '--json'], [
      Buffer.from('password=demo!42 postgresql://demo:fake@db.example.test/app'),
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toStrictEqual({
      findingsCount: 2, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
    });
  });

  it('omits all text in a JSON dry run', async () => {
    const result = await run(['--dry-run', '--json', 'private me@example.org 13800138000']);
    expect(result.exitCode).toBe(0);
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toEqual({
      findingsCount: 2,
      categories: ['EMAIL', 'PHONE'],
      retryable: false,
    });
  });

  it('prints a count without echoing unmatched input in a plain dry run', async () => {
    expect(await run(['--dry-run', 'private'])).toEqual({
      stdout: 'Found 0 matches.\n',
      stderr: '',
      exitCode: 0,
    });
  });

  describe('--fail-on-findings', () => {
    const flag = '--fail-on-findings';

    it('documents the exit codes and keeps help successful', async () => {
      const result = await run([flag, '--help']);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain(flag);
      expect(result.stderr).toBe('');
    });

    it('treats the flag after -- as input and keeps the default exit code', async () => {
      expect(await run(['--', flag, 'a@example.com'])).toStrictEqual({
        stdout: '--fail-on-findings [EMAIL_1]', stderr: '', exitCode: 0,
      });
    });

    it('exits 0 and preserves clean input', async () => {
      const text = 'order_id=1234567890';
      expect(await run([flag, text])).toStrictEqual({ stdout: text, stderr: '', exitCode: 0 });
    });

    it('exits 0 on empty stdin in a JSON dry run', async () => {
      const result = await run([flag, '--dry-run', '--json']);
      expect(result.exitCode).toBe(0);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toStrictEqual({ findingsCount: 0, categories: [], retryable: false });
    });

    it('exits 2 and writes the usual redacted text without an error', async () => {
      expect(await run([flag, 'a@example.com'])).toStrictEqual({
        stdout: '[EMAIL_1]', stderr: '', exitCode: 2,
      });
    });

    it('exits 2 for a custom match and preserves JSON redaction', async () => {
      const result = await run([flag, '--pattern', 'CASE-\\d+', '--mode', 'mask', '--json', 'CASE-7']);
      expect(result.exitCode).toBe(2);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toStrictEqual({
        redactedText: 'CA**-7', findingsCount: 1, categories: ['CUSTOM'], retryable: false,
      });
    });

    it('keeps the summary on stderr when repeated findings reuse a placeholder', async () => {
      expect(await run([flag, '--include-summary', '--stable-placeholders', 'a@example.com a@example.com']))
        .toStrictEqual({
          stdout: '[EMAIL_1] [EMAIL_1]', stderr: 'Redacted 2 matches (EMAIL=2).\n', exitCode: 2,
        });
    });

    it('exits 2 without echoing the input in a plain dry run', async () => {
      expect(await run([flag, '--dry-run', 'private password=demo42'])).toStrictEqual({
        stdout: 'Found 1 match (PASSWORD).\n', stderr: '', exitCode: 2,
      });
    });

    it('exits 2 and returns only statistics for a JSON dry run over stdin', async () => {
      const result = await run([flag, '--dry-run', '--json', '--include-summary'], [
        Buffer.from('private alice@'), Buffer.from('example.com 13800138000'),
      ]);
      expect(result.exitCode).toBe(2);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toStrictEqual({
        findingsCount: 2, categories: ['EMAIL', 'PHONE'], categoryCounts: { EMAIL: 1, PHONE: 1 }, retryable: false,
      });
    });

    it.each([
      { args: ['--mode', 'unknown'], code: 'INVALID_ARGS' },
      { args: ['--dry-run', '--pattern', '[private-pattern'], code: 'INVALID_PATTERN' },
      { args: ['--pattern', '[private-pattern'], code: 'INVALID_PATTERN' },
    ])('prioritizes $code over potential findings ($args)', async ({ args, code }) => {
      const result = await run([flag, '--json', ...args, 'private@example.com']);
      expect(result.exitCode).toBe(1);
      expect(result.stdout).toBe('');
      expect(result.stderr).not.toContain('private');
      expect(JSON.parse(result.stderr)).toStrictEqual({ code, message: expect.any(String), retryable: false });
    });

    it('exits 1 on a read error without reporting partial findings', async () => {
      function* brokenInput() {
        yield Buffer.from('private@example.com');
        throw new Error('private failure');
      }
      expect(await run([flag, '--dry-run'], brokenInput())).toStrictEqual({
        stdout: '', stderr: 'Could not complete the command.\n', exitCode: 1,
      });
    });
  });

  describe('--include-summary', () => {
    const input = 'a@example.com 13800138000 a@example.com';

    it('counts every occurrence even when JSON placeholders are reused', async () => {
      const result = await run(['--json', '--include-summary', '--stable-placeholders', input]);
      expect(result.exitCode).toBe(0);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toStrictEqual({
        redactedText: '[EMAIL_1] [PHONE_1] [EMAIL_1]',
        findingsCount: 3, categories: ['EMAIL', 'PHONE'], retryable: false,
        categoryCounts: { EMAIL: 2, PHONE: 1 },
      });
    });

    it.each([
      { text: 'private CASE-7 CASE-7', findingsCount: 2, categories: ['CUSTOM'], categoryCounts: { CUSTOM: 2 } },
      { text: 'private', findingsCount: 0, categories: [], categoryCounts: {} },
    ])('returns only statistics for a JSON dry run (%#)', async ({ text, ...stats }) => {
      const args = ['--dry-run', '--json', '--include-summary', '--pattern', 'CASE-\\d+'];
      const result = await run(args, [Buffer.from(text)]);
      expect(result.exitCode).toBe(0);
      expect(result.stderr).toBe('');
      expect(JSON.parse(result.stdout)).toStrictEqual({ ...stats, retryable: false });
    });

    it('prints only counts to stdout in a plain dry run', async () => {
      expect(await run(['--dry-run', '--include-summary', input])).toStrictEqual({
        stdout: 'Found 3 matches (EMAIL=2, PHONE=1).\n', stderr: '', exitCode: 0,
      });
    });

    it('keeps the plain redacted output separate from the summary', async () => {
      expect(await run(['--include-summary', input])).toStrictEqual({
        stdout: '[EMAIL_1] [PHONE_1] [EMAIL_2]',
        stderr: 'Redacted 3 matches (EMAIL=2, PHONE=1).\n', exitCode: 0,
      });
    });
  });

  it.each([
    { args: ['--mode', 'private-mode'], code: 'INVALID_ARGS' },
    { args: ['--private-option'], code: 'INVALID_ARGS' },
    { args: ['--stable-placeholders=private-value'], code: 'INVALID_ARGS' },
    { args: ['--include-summary=private-value'], code: 'INVALID_ARGS' },
    { args: ['--fail-on-findings=private-value'], code: 'INVALID_ARGS' },
    { args: ['--mcp'], code: 'INVALID_ARGS' },
    { args: ['--pattern', '[private-pattern'], code: 'INVALID_PATTERN' },
  ])('reports $code to stderr without echoing arguments ($args)', async ({ args, code }) => {
    const result = await run(['--json', ...args, 'private-text']);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe('');
    expect(result.stderr).not.toContain('private');
    expect(JSON.parse(result.stderr)).toEqual({
      code,
      message: expect.any(String),
      retryable: false,
    });
  });
});
