import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { REDACTION_MODES, scrubLocalText } from '../../index.js';
import { customPatternsSchema, findingFields, includeSummarySchema, summary, toolError } from './shared.js';

const inputSchema = z.object({
  text: z.string().describe('Plain text to redact locally.'),
  mode: z.enum(REDACTION_MODES).optional().describe('Defaults to placeholder.'),
  stablePlaceholders: z.boolean().optional().describe(
    'In placeholder mode, reuse a label for exact repeats in the same category within this call. Defaults to false.',
  ),
  customPatterns: customPatternsSchema,
  includeSummary: includeSummarySchema,
});

const outputSchema = z.object({
  redactedText: z.string(),
  ...findingFields,
  retryable: z.literal(false),
});

export function registerRedactTool(server: McpServer): void {
  server.registerTool('redact_text', {
    description: 'Redact emails, phone numbers, tokens, passwords, database URLs with passwords, Chinese ID numbers and custom matches locally.',
    inputSchema,
    outputSchema,
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, (input) => {
    const result = scrubLocalText(input);
    if ('code' in result) return toolError(result);
    return {
      content: summary('Redacted', result),
      structuredContent: result,
    };
  });
}
