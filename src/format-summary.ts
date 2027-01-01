import type { ScanResult } from './index.js';

/** CLI and MCP summaries only use statistics, never the matched text. */
export function formatSummary(
  verb: 'Found' | 'Redacted',
  { findingsCount, categories, categoryCounts }: ScanResult,
): string {
  const labels = categoryCounts
    ? categories.map(category => `${category}=${categoryCounts[category]}`)
    : categories;
  const details = labels.length ? ` (${labels.join(', ')})` : '';
  return `${verb} ${findingsCount} ${findingsCount === 1 ? 'match' : 'matches'}${details}.`;
}
