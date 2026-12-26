#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import pkg from '../../package.json' with { type: 'json' };
import { registerRedactTool } from './tools/redact.js';

serveStdio(() => {
  const server = new McpServer({ name: pkg.name, version: pkg.version });
  registerRedactTool(server);
  return server;
});
