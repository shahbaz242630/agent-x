// The status words a payment's row may keep, read long after the adapter that
// gave them (partner S225: moving partner leaves earlier payments readable).
import { describe, expect, it } from 'vitest';

import { KEPT_STATUS_WORDS, keptWordState } from './kept-status-words.ts';
import { UAE_PAYMENT_STATUSES } from './uae-payment-status.ts';

describe('the kept status words', () => {
  it('reads each of the standard’s words as unproven, with no rail named', () => {
    expect(UAE_PAYMENT_STATUSES.map((word) => [word, keptWordState(word)])).toEqual([
      ['Pending', 'PROCESSING'],
      ['AcceptedSettlementCompleted', 'PROCESSING'],
      ['AcceptedWithoutPosting', 'PROCESSING'],
      ['AcceptedCreditSettlementCompleted', 'SUCCEEDED'],
      ['Rejected', 'UNKNOWN'],
    ]);
  });

  it('reads a word no partner names as nothing', () => {
    expect(keptWordState('Mislaid')).toBeUndefined();
    expect(keptWordState('')).toBeUndefined();
  });

  it('gives every word one reading: a word two partners share reads the same', () => {
    const readings = new Map<string, Set<string>>();
    for (const [word, state] of KEPT_STATUS_WORDS) readings.set(word, (readings.get(word) ?? new Set()).add(state));
    for (const [, states] of readings) expect(states.size).toBe(1);
  });
});
