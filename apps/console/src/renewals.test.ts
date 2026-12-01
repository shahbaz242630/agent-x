// 5B4: what a renewal's confirm answers is believed only as the bank's page of
// a renewal by its UUID, and its page is kept in this tab, or not at all where
// storage is blocked, never failing the page.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { atBankIn, bankPageOf, forgetBankPage, isRenewalConfirm, keepBankPage } from './renewals.ts';

const ID = '0199a0f0-0000-7000-8000-0000000000e9';
const URL = 'https://bank.fake-partner.invalid/authorise/renew1';
const AT = '2099-01-01T00:00:00.000Z';

afterEach(() => {
  vi.restoreAllMocks();
  sessionStorage.clear();
});

describe('a renewal’s confirm answer (5B4)', () => {
  it('reads the bank page of a renewal named by its UUID', () => {
    expect(atBankIn({ renewal: { id: ID, expiresAt: AT }, authoriseUrl: URL })).toEqual({
      id: ID,
      authoriseUrl: URL,
      expiresAt: AT,
    });
  });

  it.each([
    ['nothing', null],
    ['a key', { key: 'ax_live_secret' }],
    ['no renewal', { authoriseUrl: URL }],
    ['a page not text', { renewal: { id: ID, expiresAt: AT }, authoriseUrl: 1 }],
    ['a renewal not an object', { renewal: null, authoriseUrl: URL }],
    ['a renewal with no ID', { renewal: { expiresAt: AT }, authoriseUrl: URL }],
    ['an ID that isn’t one', { renewal: { id: '../x', expiresAt: AT }, authoriseUrl: URL }],
    ['no time', { renewal: { id: ID }, authoriseUrl: URL }],
  ])('believes none from %s', (_what, answer) => {
    expect(atBankIn(answer)).toBeUndefined();
  });

  it('tells a renewal’s confirm address from any other', () => {
    expect(isRenewalConfirm(`/v1/funding-sources/${ID}/renewals/confirm`)).toBe(true);
    expect(isRenewalConfirm(`/v1/funding-sources/${ID}/refresh/confirm`)).toBe(false);
    expect(isRenewalConfirm(`/v1/funding-sources/${ID}/x/renewals/confirm`)).toBe(false);
  });
});

describe('a renewal’s bank page kept in this tab (5B4)', () => {
  it('is kept, found and forgotten by renewal', () => {
    keepBankPage({ id: ID, authoriseUrl: URL, expiresAt: AT });
    expect(bankPageOf(ID)).toBe(URL);
    forgetBankPage(ID);
    expect(bankPageOf(ID)).toBeUndefined();
  });

  it('is never kept, found or forgotten where storage is blocked, and nothing fails', () => {
    const blocked = () => {
      throw new DOMException('blocked', 'SecurityError');
    };
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(blocked);
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(blocked);
    vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(blocked);
    expect(() => {
      keepBankPage({ id: ID, authoriseUrl: URL, expiresAt: AT });
    }).not.toThrow();
    expect(bankPageOf(ID)).toBeUndefined();
    expect(() => {
      forgetBankPage(ID);
    }).not.toThrow();
  });
});
