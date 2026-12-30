import { McpServer } from '@modelcontextprotocol/server';
import pkg from '../../package.json' with { type: 'json' };
import { registerRedactTool } from './tools/redact.js';
import { registerScanTool } from './tools/scan.js';

export function createServer(): McpServer {
  const server = new McpServer({ name: pkg.name, version: pkg.version });
  registerRedactTool(server);
  registerScanTool(server);
  return server;
}
