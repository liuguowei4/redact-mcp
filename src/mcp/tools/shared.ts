import { z } from 'zod';
import { formatSummary } from '../../format-summary.js';
import { CATEGORIES, type ScanResult, type ScrubError } from '../../index.js';

export const includeSummarySchema = z.boolean().optional().describe(
  'Include occurrence counts for detected categories in categoryCounts. Defaults to false.',
);

export const customPatternsSchema = z.array(z.string()).optional().describe(
  'Trusted JavaScript regular expression sources without delimiters, evaluated with gu flags.',
);

export const findingFields = {
  findingsCount: z.number().int().nonnegative(),
  categories: z.array(z.enum(CATEGORIES)),
  categoryCounts: z.partialRecord(z.enum(CATEGORIES), z.number().int().positive()).optional(),
};

export function summary(verb: 'Found' | 'Redacted', result: ScanResult) {
  return [{ type: 'text' as const, text: formatSummary(verb, result) }];
}

export function toolError({ code, message, retryable }: ScrubError) {
  return {
    isError: true,
    content: [{ type: 'text' as const, text: JSON.stringify({ code, message, retryable }) }],
  };
}
