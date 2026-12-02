import { describe, expect, it } from 'vitest';

import { uaeBlockOf } from './uae-reject-codes.ts';

describe('what a UAE reject code says of a block (5E3, LP10)', () => {
  it.each([
    ['Consent.AccountTemporarilyBlocked', 'payer_blocked'],
    ['Consent.PermanentAccountAccessFailure', 'payer_blocked'],
    ['AANI.AC05', 'payer_blocked'],
    ['FTS.AC13', 'payer_blocked'],
    ['AANI.AC07', 'payee_blocked'],
    ['AANI.BE01', 'payee_blocked'],
    ['LFI.BE06', 'payee_blocked'],
    ['AANI.ScreeningRejected', 'regulatory_block'],
    ['FTS.RR04', 'regulatory_block'],
    ['AANI.FR01', 'regulatory_block'],
    ['AANI.RR01', 'regulatory_block'],
    ['AANI.AC06', 'unknown_block'],
    ['Consent.BusinessRuleViolation', 'unknown_block'],
  ] as const)('reads %s as %s, whatever its rail prefix', (code, block) => {
    expect(uaeBlockOf(code)).toBe(block);
  });

  it('reads a plain failure, a code it has no word for, no code, and an object’s own names as no block', () => {
    for (const code of ['AANI.AM04', 'AANI.AG01', 'AANI.AM02', 'AANI.FF01', 'LFI.InsufficientFunds', 'AANI.XX99']) {
      expect(uaeBlockOf(code)).toBeNull();
    }
    expect(uaeBlockOf(null)).toBeNull();
    expect(uaeBlockOf('AANI.constructor')).toBeNull();
    expect(uaeBlockOf('toString')).toBeNull();
  });

  it('reads a bare code with no prefix by itself', () => {
    expect(uaeBlockOf('AC07')).toBe('payee_blocked');
  });
});
