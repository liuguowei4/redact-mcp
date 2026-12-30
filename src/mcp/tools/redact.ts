import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { CATEGORIES, REDACTION_MODES, scrubLocalText } from '../../index.js';

const inputSchema = z.object({
  text: z.string().describe('Plain text to redact locally.'),
  mode: z.enum(REDACTION_MODES).optional().describe('Defaults to placeholder.'),
  stablePlaceholders: z.boolean().optional().describe(
    'In placeholder mode, reuse a label for exact repeats in the same category within this call. Defaults to false.',
  ),
  customPatterns: z.array(z.string()).optional().describe(
    'Trusted JavaScript regular expression sources without delimiters, evaluated with gu flags.',
  ),
});

const outputSchema = z.object({
  redactedText: z.string(),
  findingsCount: z.number().int().nonnegative(),
  categories: z.array(z.enum(CATEGORIES)),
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
    if ('code' in result) {
      return {
        isError: true,
        content: [{ type: 'text', text: JSON.stringify(result) }],
      };
    }
    const { findingsCount, categories } = result;
    const details = categories.length ? ` (${categories.join(', ')})` : '';
    const summary = `Redacted ${findingsCount} ${findingsCount === 1 ? 'match' : 'matches'}${details}.`;
    return {
      content: [{ type: 'text', text: summary }],
      structuredContent: result,
    };
  });
}
