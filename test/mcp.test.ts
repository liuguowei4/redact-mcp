import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import { serveStdio, StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { expect, it, onTestFinished } from 'vitest';
import { createServer } from '../src/mcp/create-server.js';

async function connect() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const lines = createInterface({ input: stdout });
  const responses = lines[Symbol.asyncIterator]();
  const handle = serveStdio(createServer, { transport: new StdioServerTransport(stdin, stdout) });
  onTestFinished(async () => {
    await handle.close();
    lines.close();
    stdin.destroy();
    stdout.destroy();
  });

  function send(method: string, params: object, id?: number) {
    stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  }

  let nextId = 1;
  async function request(method: string, params: object) {
    const id = nextId++;
    send(method, params, id);
    const response = JSON.parse((await responses.next()).value);
    expect(response).toMatchObject({ jsonrpc: '2.0', id, result: expect.any(Object) });
    return response.result;
  }

  const protocolVersion = '2025-11-25';
  const init = await request('initialize', {
    protocolVersion,
    capabilities: {},
    clientInfo: { name: 'test-client', version: '1.0.0' },
  });
  expect(init.protocolVersion).toBe(protocolVersion);
  send('notifications/initialized', {});
  return {
    list: () => request('tools/list', {}),
    call: (name: string, args: object) => request('tools/call', { name, arguments: args }),
  };
}

it('advertises the original redaction tool and a statistics-only scan tool', async () => {
  const client = await connect();
  const { tools } = await client.list();
  expect(tools).toMatchObject([
    {
      name: 'redact_text',
      inputSchema: {
        required: ['text'],
        properties: { customPatterns: { type: 'array' }, stablePlaceholders: { type: 'boolean' } },
      },
      outputSchema: {
        properties: {
          redactedText: { type: 'string' },
          categories: { items: { enum: expect.arrayContaining(['PASSWORD', 'DATABASE_URL']) } },
        },
      },
    },
    {
      name: 'scan_text',
      annotations: { readOnlyHint: true, openWorldHint: false },
      inputSchema: {
        required: ['text'],
        properties: { text: { type: 'string' }, customPatterns: { type: 'array' } },
      },
      outputSchema: {
        required: ['findingsCount', 'categories'],
        properties: { findingsCount: { type: 'integer' }, categories: { type: 'array' } },
        additionalProperties: false,
      },
    },
  ]);
  for (const { inputSchema, outputSchema } of tools) {
    expect(inputSchema.properties.includeSummary).toMatchObject({ type: 'boolean' });
    expect(outputSchema.properties.categoryCounts).toMatchObject({ type: 'object' });
    expect(outputSchema.required).not.toContain('categoryCounts');
  }
  expect(Object.keys(tools[1].inputSchema.properties).sort()).toEqual(['customPatterns', 'includeSummary', 'text']);
  expect(Object.keys(tools[1].outputSchema.properties).sort()).toEqual(['categories', 'categoryCounts', 'findingsCount']);
});

it.each(['redact_text', 'scan_text'])('%s rejects invalid includeSummary without echoing values', async (name) => {
  const client = await connect();
  const result = await client.call(name, { text: 'private-text', includeSummary: 'private-flag' });
  expect(result.isError).toBe(true);
  expect(result).not.toHaveProperty('structuredContent');
  expect(JSON.stringify(result)).not.toMatch(/private-text|private-flag|redactedText|categoryCounts/);
});

it.each(['redact_text', 'scan_text'])('%s reports invalid patterns without echoing input', async (name) => {
  const client = await connect();
  const error = await client.call(name, { text: 'alice@example.com', customPatterns: ['[private-pattern'] });
  expect(error).toMatchObject({ isError: true, content: [{ type: 'text' }] });
  expect(error).not.toHaveProperty('structuredContent');
  expect(JSON.parse(error.content[0].text)).toStrictEqual({
    code: 'INVALID_PATTERN', retryable: false, message: expect.stringMatching(/\S/),
  });
  expect(JSON.stringify(error)).not.toMatch(/alice@example\.com|private-pattern/);
});

it.each([
  { customPatterns: ['private-pattern'] },
  { text: { value: 'private-text' } },
  { text: 'private-text', customPatterns: 'private-pattern' },
])('scan_text rejects malformed arguments without returning their values (%#)', async (args) => {
  const client = await connect();
  const result = await client.call('scan_text', args);
  expect(result.isError).toBe(true);
  expect(result).not.toHaveProperty('structuredContent');
  expect(JSON.stringify(result)).not.toMatch(/private-text|private-pattern|redactedText/);
});

it('keeps redact_text results and isolates placeholders per stdio call', async () => {
  const client = await connect();
  const text = 'alice@example.com';
  const result = await client.call('redact_text', { text });
  expect(result.isError).not.toBe(true);
  expect(result.content).toEqual([{ type: 'text', text: expect.stringContaining('EMAIL') }]);
  expect(result.structuredContent).toStrictEqual({
    redactedText: '[EMAIL_1]', findingsCount: 1, categories: ['EMAIL'], retryable: false,
  });
  expect(JSON.stringify(result)).not.toContain(text);

  const repeated = 'alice@example.com bob@example.com alice@example.com';
  const reversed = 'bob@example.com alice@example.com bob@example.com';
  for (const [args, redactedText] of [
    [{ text: repeated }, '[EMAIL_1] [EMAIL_2] [EMAIL_3]'],
    [{ text: repeated, stablePlaceholders: true }, '[EMAIL_1] [EMAIL_2] [EMAIL_1]'],
    [{ text: reversed, stablePlaceholders: true }, '[EMAIL_1] [EMAIL_2] [EMAIL_1]'],
  ] as const) {
    const reply = await client.call('redact_text', args);
    expect(reply.isError).not.toBe(true);
    expect(reply.content).toEqual([{ type: 'text', text: 'Redacted 3 matches (EMAIL).' }]);
    expect(reply.structuredContent).toStrictEqual({
      redactedText, findingsCount: 3, categories: ['EMAIL'], retryable: false,
    });
    expect(JSON.stringify(reply)).not.toContain('@example.com');
  }

  const credentials = await client.call('redact_text', {
    text: 'password=demo!42 postgresql://demo:fake@db.example.test/app',
  });
  expect(credentials.isError).not.toBe(true);
  expect(credentials.content).toEqual([{ type: 'text', text: 'Redacted 2 matches (PASSWORD, DATABASE_URL).' }]);
  expect(credentials.structuredContent).toStrictEqual({
    redactedText: 'password=[PASSWORD_1] [DATABASE_URL_1]',
    findingsCount: 2, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
  });
  expect(JSON.stringify(credentials)).not.toMatch(/demo!42|demo:fake|db\.example\.test/);
});

it.each([
  { text: '', count: 0, categories: [], summary: 'Found 0 matches.' },
  { text: 'private note order_id=1234567890', count: 0, categories: [], summary: 'Found 0 matches.' },
  { text: 'private note alice@example.com', count: 1, categories: ['EMAIL'], summary: 'Found 1 match (EMAIL).' },
  {
    text: 'Contact alice@example.com about CASE-42',
    customPatterns: ['CASE-\\d+'],
    count: 2, categories: ['EMAIL', 'CUSTOM'], summary: 'Found 2 matches (EMAIL, CUSTOM).',
  },
])('scan_text returns only statistics for "$text"', async ({ text, customPatterns, count, categories, summary }) => {
  const client = await connect();
  const result = await client.call('scan_text', { text, customPatterns });
  expect(result).toStrictEqual({
    content: [{ type: 'text', text: summary }],
    structuredContent: { findingsCount: count, categories },
  });
});

it('counts repeated values, merges overlaps and keeps first-seen category order across both tools', async () => {
  const client = await connect();
  const args = {
    text: 'private note password=demo42 postgres://u:fake@db.test/app password=demo42 13800138000 CASE-9',
    customPatterns: ['demo42', 'fake@db\\.test', 'CASE-\\d+', '(?=private)'],
  };
  const scan = await client.call('scan_text', args);
  const redaction = await client.call('redact_text', { ...args, stablePlaceholders: true });
  const expected = { findingsCount: 5, categories: ['PASSWORD', 'DATABASE_URL', 'PHONE', 'CUSTOM'] };
  expect(redaction.structuredContent).toMatchObject(expected);
  expect(scan).toStrictEqual({
    content: [{ type: 'text', text: 'Found 5 matches (PASSWORD, DATABASE_URL, PHONE, CUSTOM).' }],
    structuredContent: expected,
  });

  // The next scan must not reuse the prior pattern or expose any unmatched text.
  expect(await client.call('scan_text', { text: 'private note CASE-9' })).toStrictEqual({
    content: [{ type: 'text', text: 'Found 0 matches.' }],
    structuredContent: { findingsCount: 0, categories: [] },
  });
});

it('reports merged counts in first-seen order even when placeholders are reused', async () => {
  const client = await connect();
  const args = {
    text: 'private 13800138000 alice@example.com alice@example.com',
    customPatterns: ['alice', '13800138000'],
    includeSummary: true,
  };
  const counts = {
    findingsCount: 3, categories: ['PHONE', 'EMAIL'], categoryCounts: { PHONE: 1, EMAIL: 2 },
  };
  expect(await client.call('scan_text', args)).toStrictEqual({
    content: [{ type: 'text', text: 'Found 3 matches (PHONE=1, EMAIL=2).' }],
    structuredContent: counts,
  });
  expect(await client.call('redact_text', { ...args, stablePlaceholders: true })).toStrictEqual({
    content: [{ type: 'text', text: 'Redacted 3 matches (PHONE=1, EMAIL=2).' }],
    structuredContent: { ...counts, redactedText: 'private [PHONE_1] [EMAIL_1] [EMAIL_1]', retryable: false },
  });
});

it.each(['redact_text', 'scan_text'])('%s includes empty counts only when requested', async (name) => {
  const client = await connect();
  const defaults = await client.call(name, { text: '' });
  expect(defaults.structuredContent).not.toHaveProperty('categoryCounts');
  expect(await client.call(name, { text: '', includeSummary: true })).toStrictEqual({
    content: [{ type: 'text', text: name === 'scan_text' ? 'Found 0 matches.' : 'Redacted 0 matches.' }],
    structuredContent: { ...defaults.structuredContent, categoryCounts: {} },
  });
  expect(await client.call(name, { text: '', includeSummary: false })).toStrictEqual(defaults);
});
