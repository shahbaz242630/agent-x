// A kept consent's payees read back (5B, 0124): open, listed, or no early
// check for a row 0124's check never lets in.
import { describe, expect, it } from 'vitest';

import { payeesFrom } from './consent-payees.ts';

describe('payeesFrom', () => {
  it('reads an open row as open and a listed one with its limit and payees', () => {
    expect(payeesFrom({ kind: 'open', payee_limit: null, beneficiary_refs: [] })).toEqual({ kind: 'open' });
    expect(payeesFrom({ kind: 'listed', payee_limit: 10, beneficiary_refs: ['a'] })).toEqual({
      kind: 'listed',
      limit: 10,
      beneficiaryRefs: ['a'],
    });
  });

  it('reads a listed row with no limit as none, never as an open consent made up', () => {
    expect(payeesFrom({ kind: 'listed', payee_limit: null, beneficiary_refs: ['a'] })).toBeNull();
  });
});
