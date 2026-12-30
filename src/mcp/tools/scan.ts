import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import { scanLocalText } from '../../core/scrubber.js';
import { customPatternsSchema, findingFields, summary, toolError } from './shared.js';

const inputSchema = z.object({
  text: z.string().describe('Plain text to scan locally.'),
  customPatterns: customPatternsSchema,
});

const outputSchema = z.strictObject(findingFields);

export function registerScanTool(server: McpServer): void {
  server.registerTool('scan_text', {
    description: 'Scan text locally for sensitive data. Return only the match count and categories, without original or redacted text.',
    inputSchema,
    outputSchema,
    annotations: { readOnlyHint: true, openWorldHint: false },
  }, (input) => {
    const result = scanLocalText(input);
    if ('code' in result) return toolError(result);

    const { findingsCount, categories } = result;
    return {
      content: summary('Found', result),
      structuredContent: { findingsCount, categories },
    };
  });
}
