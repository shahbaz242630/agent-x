// The S68 audit: a partner's page is sent to a person's browser only when it is
// the partner's own, over HTTPS, naming no one's credentials.
import { describe, expect, it } from 'vitest';

import { isPartnerPage, limitsInAccountCurrency, payeeCovered } from './rail.ts';

const ORIGIN = 'https://bank.partner.example';

describe('isPartnerPage (the S68 audit)', () => {
  it('takes a page of the partner’s own origin, over HTTPS', () => {
    expect(isPartnerPage(`${ORIGIN}/authorise/abc?x=1`, ORIGIN)).toBe(true);
  });

  it.each([
    ['a script', 'javascript:alert(1)'],
    ['data', 'data:text/html,hi'],
    ['another host', 'https://bank.partner.example.evil.example/authorise'],
    ['another port', 'https://bank.partner.example:8443/authorise'],
    ['a name', 'https://someone@bank.partner.example/authorise'],
    ['a password', 'https://:words@bank.partner.example/authorise'],
    ['no address', 'bank.partner.example/authorise'],
  ])('refuses %s', (_what, page) => {
    expect(isPartnerPage(page, ORIGIN)).toBe(false);
  });

  it('refuses plain HTTP even from an adapter that names a plain-HTTP origin by mistake', () => {
    expect(isPartnerPage('http://bank.partner.example/authorise', 'http://bank.partner.example')).toBe(false);
  });
});

describe('limitsInAccountCurrency (the S68 audit)', () => {
  const summary = { holderName: 'Jasmine AI FZ-LLC', accountType: 'sme', currency: 'USD', hint: 'AE…7727' } as const;
  const controls = {
    currency: 'USD',
    period: 'month',
    maxPaymentMinor: 1n,
    maxPeriodMinor: 2n,
    maxPeriodPayments: 3,
  } as const;

  it('takes limits in the account’s own currency, and refuses any other', () => {
    expect(limitsInAccountCurrency({ summary, controls })).toBe(true);
    expect(limitsInAccountCurrency({ summary, controls: { ...controls, currency: 'AED' } })).toBe(false);
  });

  it('compares the codes exactly: a lower-case one from an adapter fails safe', () => {
    expect(limitsInAccountCurrency({ summary, controls: { ...controls, currency: 'usd' } })).toBe(false);
  });
});

describe('payeeCovered: whom a consent lets the business pay (5B, plan F2)', () => {
  it('covers any payee when open, and only those it lists when listed', () => {
    expect(payeeCovered({ kind: 'open' }, 'fake-beneficiary-1')).toBe(true);
    const listed = { kind: 'listed', limit: 10, beneficiaryRefs: ['fake-beneficiary-1'] } as const;
    expect(payeeCovered(listed, 'fake-beneficiary-1')).toBe(true);
    expect(payeeCovered(listed, 'fake-beneficiary-2')).toBe(false);
    expect(payeeCovered({ kind: 'listed', limit: 1, beneficiaryRefs: [] }, 'fake-beneficiary-1')).toBe(false);
  });
});
