// Rail map §4, Phase 5 plan F3 and P5-4: the UAE standard's payment statuses
// as an adapter on that standard maps them.
import { describe, expect, it } from 'vitest';

import { UAE_PAYMENT_RAILS, UAE_PAYMENT_STATUSES, uaePaymentState } from './uae-payment-status.ts';

describe('uaePaymentState (rail map §4, P5-4)', () => {
  it.each([
    ['Pending', null, false, 'PROCESSING'],
    ['AcceptedSettlementCompleted', 'AANI', false, 'PROCESSING'],
    ['AcceptedCreditSettlementCompleted', null, false, 'SUCCEEDED'],
    ['AcceptedCreditSettlementCompleted', 'FTS', false, 'SUCCEEDED'],
    // AANI's final success status (F3): paid on AANI, still on its way anywhere else or with no rail named.
    ['AcceptedWithoutPosting', 'AANI', false, 'SUCCEEDED'],
    ['AcceptedWithoutPosting', 'FTS', false, 'PROCESSING'],
    ['AcceptedWithoutPosting', 'LFI', false, 'PROCESSING'],
    ['AcceptedWithoutPosting', null, false, 'PROCESSING'],
    // A rejection is a failure only with the partner's proof that nothing was debited (STA-4).
    ['Rejected', 'AANI', true, 'FAILED'],
    ['Rejected', null, false, 'UNKNOWN'],
  ] as const)('%s on %s, no debit proven %s: %s', (status, rail, noDebitProven, state) => {
    expect(uaePaymentState({ status, rail, noDebitProven })).toBe(state);
  });

  it('maps every one of the standard’s five statuses on every rail', () => {
    expect(UAE_PAYMENT_STATUSES).toHaveLength(5);
    for (const status of UAE_PAYMENT_STATUSES) {
      for (const rail of [...UAE_PAYMENT_RAILS, null]) {
        expect(['PROCESSING', 'SUCCEEDED', 'FAILED', 'UNKNOWN']).toContain(
          uaePaymentState({ status, rail, noDebitProven: false }),
        );
      }
    }
  });
});
