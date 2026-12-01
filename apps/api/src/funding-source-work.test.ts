// A partner's page is sent to a browser only when it is the partner's own over
// HTTPS and one Agent X can keep as given (0126's check on a renewal's page: at
// most 2048 printable ASCII characters, no raw space), so a page that couldn't
// be kept is refused before anything is written, never a failed insert after
// the partner was asked (the #830 review).
import type { FinancialRailAdapter } from '@agentx/core/modules/providers';
import type { Logger } from '@agentx/platform/observability';
import { describe, expect, it, vi } from 'vitest';

import { onPartnerPage } from './funding-source-work.ts';

const ORIGIN = 'https://bank.fake-partner.invalid';
const rail = { authoriseOrigin: ORIGIN, identity: { partner: 'fake_bank' } } as unknown as FinancialRailAdapter;

function told() {
  const error = vi.fn();
  return { log: { error } as unknown as Logger, error };
}

/** The partner's own page, exactly `length` characters long. */
const pageOf = (length: number): string => `${ORIGIN}/a?x=${'b'.repeat(length - ORIGIN.length - 5)}`;

describe('a partner’s page Agent X sends a browser to (5B3b review)', () => {
  it('takes the partner’s own HTTPS page, up to 2048 characters', () => {
    const { log, error } = told();
    expect(pageOf(2048)).toHaveLength(2048);
    expect(onPartnerPage(`${ORIGIN}/authorise/abc`, rail, log)).toBe(true);
    expect(onPartnerPage(pageOf(2048), rail, log)).toBe(true);
    expect(error).not.toHaveBeenCalled();
  });

  it.each([
    ['one character past 2048', pageOf(2049)],
    ['a raw space', `${ORIGIN}/a b`],
    ['a control character', `${ORIGIN}/a\tb`],
    ['a character past ASCII', `${ORIGIN}/café`],
  ])('refuses a page it couldn’t keep: %s, telling why', (_what, url) => {
    const { log, error } = told();
    expect(onPartnerPage(url, rail, log)).toBe(false);
    expect(error).toHaveBeenCalledWith('funding_sources.partner_page_refused', {
      partner: 'fake_bank',
      why: 'not_keepable',
    });
  });

  it('refuses a page that isn’t the partner’s own, telling why', () => {
    const { log, error } = told();
    expect(onPartnerPage('https://elsewhere.example/authorise/x', rail, log)).toBe(false);
    expect(error).toHaveBeenCalledWith('funding_sources.partner_page_refused', {
      partner: 'fake_bank',
      why: 'not_its_origin',
    });
  });
});
