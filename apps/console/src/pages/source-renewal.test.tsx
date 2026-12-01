// 5B4: a bank account's approved suppliers, against a stand-in API. Shown only
// for a consent that lists them: how many it names of how many it may, which,
// and the lists sent before. An admin sends a new list (those named now ticked
// first, never past the limit) by passkey; its confirm answers the bank's page,
// offered and kept in this tab; back from the bank, the admin asks how it
// ended, each outcome said plainly, the refresh's key held until the API
// decides. Every refusal in plain words.
import { createMemoryHistory } from '@tanstack/react-router';
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { App, createConsoleRouter, createQueries } from '../app.tsx';

vi.mock('../navigate.ts', () => ({ goTo: vi.fn() }));
const { goTo } = await import('../navigate.ts');

const ORG = { id: '0199a0f0-0000-7000-8000-00000000aaaa', name: 'Staging-Test-Org-1', role: 'admin', frozen: false };
const ME = '0199a0f0-0000-7000-8000-000000000011';
const SOURCE = '0199a0f0-0000-7000-8000-0000000000f1';
const RENEWAL = '0199a0f0-0000-7000-8000-0000000000e9';
const CHALLENGE = '0199a0f0-0000-7000-8000-0000000c0ffe';
const ACME = '0199a0f0-0000-7000-8000-0000000000a1';
const BETA = '0199a0f0-0000-7000-8000-0000000000a2';
const GULF = '0199a0f0-0000-7000-8000-0000000000a3';
const DRAFT = '0199a0f0-0000-7000-8000-0000000000a4';
const GONE = '0199a0f0-0000-7000-8000-0000000000a5';
const PAST = '2026-01-01T00:00:00.000Z';
const FUTURE = '2099-01-01T00:00:00.000Z';
const BANK_PAGE = 'https://bank.fake-partner.invalid/authorise/renew1';

const source = (change: Record<string, unknown> = {}) => ({
  id: SOURCE,
  status: 'ACTIVE',
  availability: 'ACTIVE',
  consentStatus: 'Authorised',
  consentExpiresAt: FUTURE,
  holderName: 'Staging Test Org 1 LLC',
  accountType: 'sme',
  hint: 'AE…6026',
  controls: { currency: 'AED', period: null, maxPaymentMinor: null, maxPeriodMinor: null, maxPeriodPayments: null },
  consentExpiry: 'pause',
  ...change,
});
const renewal = (change: Record<string, unknown> = {}) => ({
  id: RENEWAL,
  status: 'open',
  supplierIds: [ACME, GULF],
  startedBy: ME,
  expiresAt: FUTURE,
  createdAt: PAST,
  settledAt: null,
  ...change,
});
const listed = (change: Record<string, unknown> = {}) => ({
  renewals: [],
  consent: { kind: 'listed', limit: 3, used: 2, coveredSupplierIds: [ACME, BETA] },
  ...change,
});
const SUPPLIERS = [
  { id: ACME, displayName: 'Acme Trading LLC', status: 'VERIFIED' },
  { id: BETA, displayName: 'Beta Foods', status: 'VERIFIED' },
  { id: GULF, displayName: 'Gulf Office Supplies', status: 'VERIFIED' },
  { id: DRAFT, displayName: 'Not Yet Verified Co', status: 'UNVERIFIED' },
];

interface Answer {
  readonly status: number;
  readonly body?: unknown;
}
let answers: Map<string, Answer[]>;
let sent: { method: string; path: string; body: unknown; key: string | null }[];

const answer = (at: string, ...given: Answer[]) => answers.set(at, given);
const refused = (status: number, code: string) => ({ status, body: { error: { code } } });
const at = `/v1/funding-sources/${SOURCE}`;
const page = `/more/sources/${SOURCE}`;
const refreshAt = `POST ${at}/renewals/${RENEWAL}/refresh`;
const keptPage = `agentx.source-renewal.${RENEWAL}`;

function as(role: string, renewals: unknown = listed(), shown: unknown = source()) {
  answer('GET /v1/auth/session', {
    status: 200,
    body: { userId: ME, authenticatedAt: PAST, methods: ['pwd'], idleExpiresAt: FUTURE, expiresAt: FUTURE },
  });
  answer('GET /v1/auth/organizations', { status: 200, body: { organizations: [{ ...ORG, role }], unreadable: [] } });
  answer('GET /v1/integrity-hold', {
    status: 200,
    body: { hold: { status: 'CLEAR', version: 1, since: PAST, reason: null, foundOn: null } },
  });
  answer(`GET ${at}`, { status: 200, body: shown });
  answer(`GET ${at}/renewals`, { status: 200, body: renewals });
  answer('GET /v1/suppliers', { status: 200, body: { suppliers: SUPPLIERS, next: null, unchecked: [] } });
}

beforeEach(() => {
  answers = new Map();
  sent = [];
  sessionStorage.clear();
  vi.mocked(goTo).mockClear();
  vi.stubGlobal(
    'fetch',
    vi.fn((path: string, init: RequestInit) => {
      const method = init.method ?? 'GET';
      const body: unknown = typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
      sent.push({ method, path, body, key: new Headers(init.headers).get('idempotency-key') });
      const queue = answers.get(`${method} ${path.split('?')[0] ?? path}`);
      const next = queue === undefined ? undefined : queue.length > 1 ? queue.shift() : queue[0];
      const { status, body: reply } = next ?? refused(404, 'NOT_FOUND');
      if (status === 0) return Promise.reject(new TypeError('Failed to fetch'));
      return Promise.resolve(new Response(JSON.stringify(reply ?? {}), { status }));
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function open(path: string) {
  render(
    <App queries={createQueries()} router={createConsoleRouter(createMemoryHistory({ initialEntries: [path] }))} />,
  );
}

const posts = () => sent.filter((one) => one.method === 'POST');
const press = async (name: string | RegExp) => {
  await userEvent.click(await screen.findByRole('button', { name }));
};
const section = async () => {
  const heading = await screen.findByRole('heading', { name: 'Suppliers your bank approved' });
  const found = heading.closest('section');
  if (found === null) throw new Error('no section');
  return within(found);
};

describe('a bank account’s approved suppliers (5B4)', () => {
  it.each([
    ['open to any supplier', { kind: 'open', limit: null, used: null, coveredSupplierIds: [] }],
    ['not kept by Agent X', { kind: 'unknown', limit: null, used: null, coveredSupplierIds: [] }],
  ])('shows nothing for a consent %s', async (_what, consent) => {
    as('admin', listed({ consent }));
    open(page);
    expect(await screen.findByRole('heading', { name: 'Staging Test Org 1 LLC' })).toBeDefined();
    await screen.findByText(/its requests are held/);
    expect(screen.queryByRole('heading', { name: 'Suppliers your bank approved' })).toBeNull();
  });

  it('shows how many it names of how many it may, which by name, and the lists sent before', async () => {
    as(
      'admin',
      listed({
        renewals: [
          renewal({ status: 'linked', settledAt: PAST }),
          renewal({ id: GONE, status: 'unknown', supplierIds: [GONE] }),
        ],
        consent: { kind: 'listed', limit: 10, used: 2, coveredSupplierIds: [ACME, GONE] },
      }),
    );
    open(page);
    const shown = await section();
    expect(shown.getByText('Names 2 of the 10 suppliers it may.')).toBeDefined();
    expect(await shown.findByText('Acme Trading LLC')).toBeDefined();
    // One no list read so far names: by its ID alone.
    expect(shown.getAllByText(GONE).length).toBeGreaterThan(0);
    expect(shown.getByText('Approved')).toBeDefined();
    expect(shown.getByText('Ended unknown')).toBeDefined();
    expect(shown.getByText(/^2 suppliers · sent/)).toBeDefined();
    expect(shown.getByRole('button', { name: 'Re-approve at your bank' })).toBeDefined();
  });

  it('says a consent made at linking names suppliers Agent X doesn’t know yet', async () => {
    as('admin', listed({ consent: { kind: 'listed', limit: 10, used: 4, coveredSupplierIds: [] } }));
    open(page);
    expect((await section()).getByText(/it was approved when the account was linked/)).toBeDefined();
  });

  it('shows a viewer the approval with nothing to press', async () => {
    as('viewer');
    open(page);
    const shown = await section();
    expect(shown.getByText('Only an admin can send your bank a new list.')).toBeDefined();
    expect(shown.queryByRole('button')).toBeNull();
  });

  it('offers an admin nothing to send for an ended account', async () => {
    as('admin', listed(), source({ status: 'ENDED', availability: 'UNAVAILABLE' }));
    open(page);
    const shown = await section();
    expect(shown.queryByRole('button')).toBeNull();
    expect(shown.queryByText(/Only an admin/)).toBeNull();
  });

  it('offers to read it again when it couldn’t be read', async () => {
    as('admin');
    answer(`GET ${at}/renewals`, refused(403, 'FORBIDDEN'), { status: 200, body: listed() });
    open(page);
    await press('Try again');
    expect(await section()).toBeDefined();
  });
});

describe('sending the bank a new list (5B4)', () => {
  it('ticks those it names first, offers only verified suppliers, and holds the list to its limit', async () => {
    as('admin');
    open(page);
    await press('Re-approve at your bank');
    const acme = await screen.findByRole('checkbox', { name: /Acme Trading LLC/ });
    const beta = screen.getByRole('checkbox', { name: /Beta Foods/ });
    const gulf = screen.getByRole('checkbox', { name: /Gulf Office Supplies/ });
    expect((acme as HTMLInputElement).checked).toBe(true);
    expect((beta as HTMLInputElement).checked).toBe(true);
    expect((gulf as HTMLInputElement).checked).toBe(false);
    expect(screen.queryByRole('checkbox', { name: /Not Yet Verified/ })).toBeNull();
    expect(screen.getByText('2 of 3 chosen.')).toBeDefined();
    await userEvent.click(gulf);
    expect(screen.getByText('3 of 3 chosen.')).toBeDefined();
    expect(screen.getByText(/The list is full/)).toBeDefined();
    await userEvent.click(beta);
    expect((beta as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText('2 of 3 chosen.')).toBeDefined();
  });

  it('never ticks or offers a supplier named now but no longer verified, saying why', async () => {
    as('admin', listed({ consent: { kind: 'listed', limit: 3, used: 2, coveredSupplierIds: [ACME, DRAFT] } }));
    answer(`POST ${at}/renewals`, { status: 202, body: { stepUpChallengeId: CHALLENGE } });
    open(page);
    await press('Re-approve at your bank');
    expect(await screen.findByText(/no longer verified, so not on the new list: Not Yet Verified Co/)).toBeDefined();
    expect(screen.queryByRole('checkbox', { name: /Not Yet Verified/ })).toBeNull();
    expect(screen.getByText('1 of 3 chosen.')).toBeDefined();
    await press('Send to my bank');
    await vi.waitFor(() => {
      expect(posts()[0]?.body).toEqual({ supplierIds: [ACME] });
    });
  });

  it('stops ticking past the limit', async () => {
    as('admin', listed({ consent: { kind: 'listed', limit: 2, used: 2, coveredSupplierIds: [ACME, BETA] } }));
    open(page);
    await press('Re-approve at your bank');
    const gulf = await screen.findByRole('checkbox', { name: /Gulf Office Supplies/ });
    expect((gulf as HTMLInputElement).disabled).toBe(true);
  });

  it('can’t send an empty list, and is cancelled with nothing sent', async () => {
    as('admin', listed({ consent: { kind: 'listed', limit: 3, used: 0, coveredSupplierIds: [] } }));
    open(page);
    await press('Re-approve at your bank');
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Send to my bank' }).disabled).toBe(true);
    await press('Cancel');
    expect(screen.getByRole('button', { name: 'Re-approve at your bank' })).toBeDefined();
    expect(posts()).toHaveLength(0);
  });

  it('keeps a named supplier no list has read yet, by its ID, and reads more suppliers on Show more', async () => {
    as('admin', listed({ consent: { kind: 'listed', limit: 3, used: 1, coveredSupplierIds: [GONE] } }));
    answer(
      'GET /v1/suppliers',
      { status: 200, body: { suppliers: SUPPLIERS.slice(0, 1), next: 'c1', unchecked: [] } },
      { status: 200, body: { suppliers: SUPPLIERS.slice(1), next: null, unchecked: [] } },
    );
    open(page);
    await press('Re-approve at your bank');
    expect((screen.getAllByRole('checkbox')[0] as HTMLInputElement).checked).toBe(true);
    expect(screen.queryByRole('checkbox', { name: /Beta Foods/ })).toBeNull();
    await press('Show more');
    expect(await screen.findByRole('checkbox', { name: /Beta Foods/ })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('asks with the whole list, keeps the change, and goes to sign in again by passkey', async () => {
    as('admin');
    answer(`POST ${at}/renewals`, { status: 202, body: { stepUpChallengeId: CHALLENGE } });
    open(page);
    await press('Re-approve at your bank');
    await userEvent.click(await screen.findByRole('checkbox', { name: /Gulf Office Supplies/ }));
    await press('Send to my bank');
    await vi.waitFor(() => {
      expect(goTo).toHaveBeenCalledWith(expect.stringContaining(`/v1/auth/step-up?challenge=${CHALLENGE}`));
    });
    expect(posts()[0]?.body).toEqual({ supplierIds: [ACME, BETA, GULF] });
    // Sent: the form closes.
    expect(await screen.findByRole('button', { name: 'Re-approve at your bank' })).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Send to my bank' })).toBeNull();
    const kept: unknown = JSON.parse(sessionStorage.getItem(`agentx.step-up.${CHALLENGE}`) ?? 'null');
    expect(kept).toMatchObject({
      label: 'Send a new list of 3 suppliers for Staging Test Org 1 LLC to your bank',
      confirmPath: `${at}/renewals/confirm`,
      body: { supplierIds: [ACME, BETA, GULF] },
    });
  });

  it.each([
    ['CONSENT_PAYEE_LIMIT', 'more suppliers than your bank consent allows'],
    ['CONSENT_PAYEES_OPEN', "doesn't list suppliers"],
    ['RENEWAL_ALREADY_OPEN', 'already waiting at your bank'],
    ['RENEWAL_NOT_OFFERED', "can't take a new list of suppliers yet"],
    ['RENEWAL_SUPPLIER_NOT_PAYABLE', 'no verified bank details'],
    ['SOURCE_NOT_USABLE', 'has ended'],
  ])('says %s in plain words', async (code, said) => {
    as('admin');
    answer(`POST ${at}/renewals`, refused(409, code));
    open(page);
    await press('Re-approve at your bank');
    await press('Send to my bank');
    expect(await screen.findByText(new RegExp(said))).toBeDefined();
    expect(goTo).not.toHaveBeenCalled();
  });

  it('refuses an ask the API made with no passkey, never saying it sent', async () => {
    as('admin');
    answer(`POST ${at}/renewals`, { status: 200, body: {} });
    open(page);
    await press('Re-approve at your bank');
    await press('Send to my bank');
    expect(await screen.findByText(/didn't ask for your passkey/)).toBeDefined();
  });
});

describe('confirming a new list once signed in again (5B4)', () => {
  const back = () => {
    sessionStorage.setItem(
      `agentx.step-up.${CHALLENGE}`,
      JSON.stringify({
        challenge: CHALLENGE,
        label: 'Send a new list of 3 suppliers for Staging Test Org 1 LLC to your bank',
        confirmPath: `${at}/renewals/confirm`,
        body: { supplierIds: [ACME, BETA, GULF] },
        organization: ORG.id,
        idempotencyKey: '0199a0f0-0000-7000-8000-0000000000c1',
      }),
    );
    open(`${page}?stepped=${CHALLENGE}`);
  };

  it('sends it, offers the bank’s page in a new tab, and keeps it in this tab', async () => {
    as('admin');
    answer(`POST ${at}/renewals/confirm`, {
      status: 201,
      body: { renewal: renewal({ supplierIds: [ACME, BETA, GULF] }), authoriseUrl: BANK_PAGE },
    });
    back();
    await press('Confirm');
    expect(await screen.findByText(/^Done: Send a new list of 3 suppliers/)).toBeDefined();
    expect(screen.getByText(/Approve the new list at your bank before/)).toBeDefined();
    const links = screen.getAllByRole('link', { name: "Open your bank's page (new tab)" });
    expect(links[0]?.getAttribute('href')).toBe(BANK_PAGE);
    expect(links[0]?.getAttribute('target')).toBe('_blank');
    expect(sessionStorage.getItem(keptPage)).toBe(BANK_PAGE);
    expect(posts()[0]?.body).toEqual({ supplierIds: [ACME, BETA, GULF], stepUpChallengeId: CHALLENGE });
  });

  it('never offers a bank page that isn’t HTTPS', async () => {
    as('admin');
    answer(`POST ${at}/renewals/confirm`, {
      status: 201,
      body: { renewal: renewal(), authoriseUrl: 'javascript:alert(1)' },
    });
    back();
    await press('Confirm');
    expect((await screen.findAllByText(/gave a page address Agent X won't open/)).length).toBeGreaterThan(0);
    expect(screen.queryByRole('link', { name: "Open your bank's page (new tab)" })).toBeNull();
  });

  it.each([
    [
      'RENEWAL_CHANGED',
      409,
      'The list or your bank consent changed while you were approving; check the list and start again.',
    ],
    [
      'RENEWAL_REFUSED_BY_PARTNER',
      409,
      'The bank partner turned down the new list. Nothing was sent. Check the suppliers and try again, and call support if it happens again.',
    ],
    [
      'STEP_UP_FAILED',
      403,
      "Your passkey sign-in wasn't for this list as it stands now. Nothing was sent. Start again.",
    ],
  ])('says %s in the account’s words, and ends it', async (code, status, said) => {
    as('admin');
    answer(`POST ${at}/renewals/confirm`, refused(status, code));
    back();
    await press('Confirm');
    expect(await screen.findByText(said)).toBeDefined();
    expect(screen.getByText(/Agent X didn't make this change: Send a new list/)).toBeDefined();
    expect(sessionStorage.getItem(`agentx.step-up.${CHALLENGE}`)).toBeNull();
  });

  it('says a record failing its check as a result unknown', async () => {
    as('admin');
    answer(`POST ${at}/renewals/confirm`, refused(503, 'INTEGRITY_FAILED'));
    back();
    await press('Confirm');
    expect(await screen.findByText(/can't say whether the new list was sent/)).toBeDefined();
    expect(screen.queryByText(/didn't make this change/)).toBeNull();
  });

  it('keeps the change to try again, with the same key, when the partner doesn’t answer', async () => {
    as('admin');
    answer(`POST ${at}/renewals/confirm`, refused(503, 'PARTNER_UNAVAILABLE'), {
      status: 201,
      body: { renewal: renewal(), authoriseUrl: BANK_PAGE },
    });
    back();
    await press('Confirm');
    expect(await screen.findByText(/couldn't be reached, so the change isn't made yet/)).toBeDefined();
    await press('Confirm');
    expect(await screen.findByText(/^Done: Send a new list/)).toBeDefined();
    expect(posts()[0]?.key).toBe(posts()[1]?.key);
  });
});

describe('back from the bank (5B4)', () => {
  const waiting = () => listed({ renewals: [renewal()] });

  it('offers the kept bank page, and says the bank hasn’t answered on a 202, with a fresh key next time', async () => {
    as('admin', waiting());
    sessionStorage.setItem(keptPage, BANK_PAGE);
    answer(refreshAt, { status: 202, body: { renewal: renewal(), source: source() } });
    open(page);
    const shown = await section();
    expect(shown.getByText(/A new list of 2 suppliers was sent/)).toBeDefined();
    expect(shown.getByRole('link', { name: "Open your bank's page (new tab)" }).getAttribute('href')).toBe(BANK_PAGE);
    expect(shown.queryByRole('button', { name: 'Re-approve at your bank' })).toBeNull();
    await press("I'm back from my bank");
    expect(await screen.findByText(/Your bank hasn't answered yet/)).toBeDefined();
    expect(sessionStorage.getItem(keptPage)).toBe(BANK_PAGE);
    await press("I'm back from my bank");
    await vi.waitFor(() => {
      expect(posts()).toHaveLength(2);
    });
    expect(posts()[0]?.key).not.toBe(posts()[1]?.key);
    expect(posts()[0]?.body).toBeUndefined();
  });

  it.each([
    ['linked', /Approved: your bank's consent now names the new list/],
    ['rejected', /Your bank turned down the new list/],
    ['expired', /ran out before it was approved/],
    ['unknown', /couldn't say how the new list ended/],
  ])('says a list %s plainly, and forgets its page', async (status, said) => {
    as('admin', waiting());
    sessionStorage.setItem(keptPage, BANK_PAGE);
    answer(refreshAt, { status: 200, body: { renewal: renewal({ status, settledAt: PAST }), source: source() } });
    open(page);
    await press("I'm back from my bank");
    expect(await screen.findByText(said)).toBeDefined();
    expect(sessionStorage.getItem(keptPage)).toBeNull();
  });

  it('says where the page is when this tab kept none, or one it won’t open', async () => {
    as('admin', waiting());
    open(page);
    expect(await screen.findByText(/opened in another window or tab/)).toBeDefined();
    cleanup();
    sessionStorage.setItem(keptPage, 'http://bank.invalid/plain');
    open(page);
    expect(await screen.findByText(/Let this list run out, then send it again/)).toBeDefined();
  });

  it('asks again with the same key after no answer, and a fresh one once decided', async () => {
    as('admin', waiting());
    answer(
      refreshAt,
      { status: 0 },
      refused(409, 'RATE_LIMITED'),
      refused(404, 'NOT_FOUND'),
      refused(404, 'NOT_FOUND'),
    );
    open(page);
    await press("I'm back from my bank");
    expect(await screen.findByText(/couldn't be reached|isn't made yet|failed/i)).toBeDefined();
    await press("I'm back from my bank");
    expect(await screen.findByText(/too many tries just now/)).toBeDefined();
    await press("I'm back from my bank");
    expect(await screen.findByText(/can't be found in this organisation any more/)).toBeDefined();
    await press("I'm back from my bank");
    await vi.waitFor(() => {
      expect(posts()).toHaveLength(4);
    });
    const keys = posts().map((one) => one.key);
    expect(keys[0]).toBe(keys[1]);
    expect(keys[1]).toBe(keys[2]);
    expect(keys[3]).not.toBe(keys[2]);
  });
});
