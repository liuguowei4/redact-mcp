import { Readable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';

// Exercise the real entry point before dist/ exists, without touching the test process.
async function run(args: string[], chunks: Buffer[] = []) {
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

  it.each([
    { args: ['--mode', 'private-mode'], code: 'INVALID_ARGS' },
    { args: ['--private-option'], code: 'INVALID_ARGS' },
    { args: ['--stable-placeholders=private-value'], code: 'INVALID_ARGS' },
    { args: ['--mcp'], code: 'INVALID_ARGS' },
    { args: ['--pattern', '[private-pattern'], code: 'INVALID_PATTERN' },
  ])('reports $code to stderr without echoing arguments ($args)', async ({ args, code }) => {
    const result = await run(['--json', ...args, 'private-text']);
    expect(result.exitCode).not.toBe(0);
    expect(result.stdout).toBe('');
    expect(result.stderr).not.toContain('private');
    expect(JSON.parse(result.stderr)).toEqual({
      code,
      message: expect.any(String),
      retryable: false,
    });
  });
});
