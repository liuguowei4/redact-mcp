import { z } from 'zod';
import { CATEGORIES, type ScrubError, type ScrubResult } from '../../index.js';

export const customPatternsSchema = z.array(z.string()).optional().describe(
  'Trusted JavaScript regular expression sources without delimiters, evaluated with gu flags.',
);

export const findingFields = {
  findingsCount: z.number().int().nonnegative(),
  categories: z.array(z.enum(CATEGORIES)),
};

export function summary(
  verb: 'Found' | 'Redacted',
  { findingsCount, categories }: Pick<ScrubResult, 'findingsCount' | 'categories'>,
) {
  const details = categories.length ? ` (${categories.join(', ')})` : '';
  const text = `${verb} ${findingsCount} ${findingsCount === 1 ? 'match' : 'matches'}${details}.`;
  return [{ type: 'text' as const, text }];
}

export function toolError({ code, message, retryable }: ScrubError) {
  return {
    isError: true,
    content: [{ type: 'text' as const, text: JSON.stringify({ code, message, retryable }) }],
  };
}
