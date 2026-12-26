import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio, StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { expect, it } from 'vitest';
import { registerRedactTool } from '../src/mcp/tools/redact.js';

it('advertises redact_text over stdio and keeps serving after an invalid pattern', async () => {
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
        inputSchema: { required: ['text'], properties: { customPatterns: { type: 'array' } } },
        outputSchema: { properties: { redactedText: { type: 'string' } } },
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
  } finally {
    await handle.close();
    lines.close();
    stdin.destroy();
    stdout.destroy();
  }
});
