import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio, StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { expect, it } from 'vitest';
import { registerRedactTool } from '../src/mcp/tools/redact.js';

it('advertises redact_text, handles invalid patterns and isolates placeholders per stdio call', async () => {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const lines = createInterface({ input: stdout });
  const responses = lines[Symbol.asyncIterator]();
  const handle = serveStdio(() => {
    const server = new McpServer({ name: 'redact-mcp', version: '0.0.0' });
    registerRedactTool(server);
    return server;
  }, { transport: new StdioServerTransport(stdin, stdout) });

  function send(method: string, params: object, id?: number) {
    stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  }

  async function request(id: number, method: string, params: object) {
    send(method, params, id);
    const response = JSON.parse((await responses.next()).value);
    expect(response).toMatchObject({ jsonrpc: '2.0', id, result: expect.any(Object) });
    return response.result;
  }

  try {
    const protocolVersion = '2025-11-25';
    const init = await request(1, 'initialize', {
      protocolVersion,
      capabilities: {},
      clientInfo: { name: 'test-client', version: '1.0.0' },
    });
    expect(init.protocolVersion).toBe(protocolVersion);
    send('notifications/initialized', {});

    expect(await request(2, 'tools/list', {})).toMatchObject({
      tools: [{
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
      }],
    });

    const text = 'alice@example.com';
    const error = await request(3, 'tools/call', {
      name: 'redact_text', arguments: { text, customPatterns: ['[private-pattern'] },
    });
    expect(error).toMatchObject({ isError: true, content: [{ type: 'text' }] });
    expect(JSON.parse(error.content[0].text)).toStrictEqual({
      code: 'INVALID_PATTERN', retryable: false, message: expect.stringMatching(/\S/),
    });
    expect(JSON.stringify(error)).not.toMatch(/alice@example\.com|private-pattern/);

    const result = await request(4, 'tools/call', { name: 'redact_text', arguments: { text } });
    expect(result.isError).not.toBe(true);
    expect(result.content).toEqual([{ type: 'text', text: expect.stringContaining('EMAIL') }]);
    expect(result.structuredContent).toStrictEqual({
      redactedText: '[EMAIL_1]', findingsCount: 1, categories: ['EMAIL'], retryable: false,
    });
    expect(JSON.stringify(result)).not.toContain(text);

    const repeated = 'alice@example.com bob@example.com alice@example.com';
    const reversed = 'bob@example.com alice@example.com bob@example.com';
    for (const [id, args, redactedText] of [
      [5, { text: repeated }, '[EMAIL_1] [EMAIL_2] [EMAIL_3]'],
      [6, { text: repeated, stablePlaceholders: true }, '[EMAIL_1] [EMAIL_2] [EMAIL_1]'],
      [7, { text: reversed, stablePlaceholders: true }, '[EMAIL_1] [EMAIL_2] [EMAIL_1]'],
    ] as const) {
      const reply = await request(id, 'tools/call', { name: 'redact_text', arguments: args });
      expect(reply.isError).not.toBe(true);
      expect(reply.content).toEqual([{ type: 'text', text: 'Redacted 3 matches (EMAIL).' }]);
      expect(reply.structuredContent).toStrictEqual({
        redactedText, findingsCount: 3, categories: ['EMAIL'], retryable: false,
      });
      expect(JSON.stringify(reply)).not.toContain('@example.com');
    }

    const credentials = await request(8, 'tools/call', {
      name: 'redact_text',
      arguments: { text: 'password=demo!42 postgresql://demo:fake@db.example.test/app' },
    });
    expect(credentials.isError).not.toBe(true);
    expect(credentials.content).toEqual([{ type: 'text', text: 'Redacted 2 matches (PASSWORD, DATABASE_URL).' }]);
    expect(credentials.structuredContent).toStrictEqual({
      redactedText: 'password=[PASSWORD_1] [DATABASE_URL_1]',
      findingsCount: 2, categories: ['PASSWORD', 'DATABASE_URL'], retryable: false,
    });
    expect(JSON.stringify(credentials)).not.toMatch(/demo!42|demo:fake|db\.example\.test/);
  } finally {
    await handle.close();
    lines.close();
    stdin.destroy();
    stdout.destroy();
  }
});
