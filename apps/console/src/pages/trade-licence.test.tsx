// 5B4: the organisation's trade licence number under More, against a
// stand-in API. Every member reads it; an admin sets it, held to the API's
// check as typed, asked and then confirmed by passkey (the shared step-up).
import { createMemoryHistory } from '@tanstack/react-router';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { App, createConsoleRouter, createQueries } from '../app.tsx';

vi.mock('../navigate.ts', () => ({ goTo: vi.fn() }));
const { goTo } = await import('../navigate.ts');

const ORG = { id: '0199a0f0-0000-7000-8000-00000000aaaa', name: 'Staging-Test-Org-1', role: 'admin', frozen: false };
const ME = '0199a0f0-0000-7000-8000-000000000011';
const CHALLENGE = '0199a0f0-0000-7000-8000-0000000c0ffe';
const PAST = '2026-01-01T00:00:00.000Z';
const FUTURE = '2099-01-01T00:00:00.000Z';
const PATH = '/v1/organization/trade-licence';
const SET = { tradeLicence: { number: 'DMCC-30412', setBy: ME, setAt: PAST } };

interface Answer {
  readonly status: number;
  readonly body?: unknown;
}
let answers: Map<string, Answer[]>;
let sent: { method: string; path: string; body: unknown }[];

const answer = (at: string, ...given: Answer[]) => answers.set(at, given);
const refused = (status: number, code: string) => ({ status, body: { error: { code } } });

function as(role: string, licence: Answer = { status: 200, body: SET }) {
  answer('GET /v1/auth/session', {
    status: 200,
    body: { userId: ME, authenticatedAt: PAST, methods: ['pwd'], idleExpiresAt: FUTURE, expiresAt: FUTURE },
  });
  answer('GET /v1/auth/organizations', { status: 200, body: { organizations: [{ ...ORG, role }], unreadable: [] } });
  answer('GET /v1/integrity-hold', {
    status: 200,
    body: { hold: { status: 'CLEAR', version: 1, since: PAST, reason: null, foundOn: null } },
  });
  answer(`GET ${PATH}`, licence);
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
      sent.push({ method, path, body });
      const queue = answers.get(`${method} ${path.split('?')[0] ?? path}`);
      const next = queue === undefined ? undefined : queue.length > 1 ? queue.shift() : queue[0];
      const { status, body: reply } = next ?? refused(404, 'NOT_FOUND');
      return Promise.resolve(new Response(JSON.stringify(reply ?? {}), { status }));
    }),
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function open(path = '/more') {
  render(
    <App queries={createQueries()} router={createConsoleRouter(createMemoryHistory({ initialEntries: [path] }))} />,
  );
}

const posts = () => sent.filter((one) => one.method === 'POST');
const press = async (name: string) => {
  await userEvent.click(await screen.findByRole('button', { name }));
};
const field = () => screen.getByRole<HTMLInputElement>('textbox', { name: 'Trade licence number' });
const save = () => screen.getByRole<HTMLButtonElement>('button', { name: 'Save with my passkey' });

describe('the organisation’s trade licence number (5B4)', () => {
  it('shows the number set, and when', async () => {
    as('admin');
    open();
    expect(await screen.findByText('DMCC-30412')).toBeDefined();
    expect(screen.getByText(/^Set /)).toBeDefined();
    expect(screen.getByRole('button', { name: 'Change it' })).toBeDefined();
  });

  it('says none is set yet, and offers an admin to set it', async () => {
    as('admin', { status: 200, body: { tradeLicence: null } });
    open();
    expect(await screen.findByText('Not set yet.')).toBeDefined();
    await press('Set it');
    expect(field().value).toBe('');
    expect(save().disabled).toBe(true);
  });

  it('shows anyone else the number with nothing to press', async () => {
    as('approver');
    open();
    expect(await screen.findByText('DMCC-30412')).toBeDefined();
    expect(screen.getByText('Only an admin can set it.')).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Change it' })).toBeNull();
  });

  it('says a number that couldn’t be read, offering nothing to change', async () => {
    as('admin', refused(403, 'FORBIDDEN'));
    open();
    expect(await screen.findByText(/can't be read just now/)).toBeDefined();
    expect(screen.queryByRole('button', { name: 'Set it' })).toBeNull();
  });

  it('holds what is typed to the API’s check before anything is sent', async () => {
    as('admin');
    open();
    await press('Change it');
    expect(field().value).toBe('DMCC-30412');
    await userEvent.clear(field());
    await userEvent.type(field(), '-CN 12');
    expect(screen.getByText(/letters, digits, '-' or '\/' only/)).toBeDefined();
    expect(save().disabled).toBe(true);
    await press('Cancel');
    expect(screen.getByRole('button', { name: 'Change it' })).toBeDefined();
    expect(posts()).toHaveLength(0);
  });

  it('asks with the number, keeps the change, and goes to sign in again by passkey', async () => {
    as('admin');
    answer(`POST ${PATH}`, { status: 202, body: { stepUpChallengeId: CHALLENGE } });
    open();
    await press('Change it');
    await userEvent.clear(field());
    await userEvent.type(field(), ' CN-1234567 ');
    await press('Save with my passkey');
    await vi.waitFor(() => {
      expect(goTo).toHaveBeenCalledWith(expect.stringContaining(`/v1/auth/step-up?challenge=${CHALLENGE}`));
    });
    expect(posts()[0]?.body).toEqual({ tradeLicence: 'CN-1234567' });
    // Sent: the form closes.
    expect(await screen.findByRole('button', { name: 'Change it' })).toBeDefined();
    expect(screen.queryByRole('textbox', { name: 'Trade licence number' })).toBeNull();
    expect(JSON.parse(sessionStorage.getItem(`agentx.step-up.${CHALLENGE}`) ?? 'null')).toMatchObject({
      label: 'Set the trade licence number to CN-1234567',
      confirmPath: `${PATH}/confirm`,
      body: { tradeLicence: 'CN-1234567' },
    });
  });

  it.each([
    ['the number already set', refused(409, 'TRADE_LICENCE_UNCHANGED'), /That is the number already set/],
    ['an ask made with no passkey', { status: 200, body: SET }, /didn't ask for your passkey/],
    ['a role that can’t', refused(403, 'FORBIDDEN'), /Only an admin can set the trade licence number/],
  ])('says %s plainly', async (_what, given, said) => {
    as('admin');
    answer(`POST ${PATH}`, given);
    open();
    await press('Change it');
    await userEvent.clear(field());
    await userEvent.type(field(), 'CN-1');
    await press('Save with my passkey');
    expect(await screen.findByText(said)).toBeDefined();
    expect(goTo).not.toHaveBeenCalled();
  });

  it('confirms the same number once signed in again', async () => {
    as('admin');
    answer(`POST ${PATH}/confirm`, { status: 200, body: { tradeLicence: { ...SET.tradeLicence, number: 'CN-1' } } });
    sessionStorage.setItem(
      `agentx.step-up.${CHALLENGE}`,
      JSON.stringify({
        challenge: CHALLENGE,
        label: 'Set the trade licence number to CN-1',
        confirmPath: `${PATH}/confirm`,
        body: { tradeLicence: 'CN-1' },
        organization: ORG.id,
        idempotencyKey: '0199a0f0-0000-7000-8000-0000000000c1',
      }),
    );
    open(`/more?stepped=${CHALLENGE}`);
    await press('Confirm');
    expect(await screen.findByText('Done: Set the trade licence number to CN-1')).toBeDefined();
    expect(posts()[0]).toMatchObject({
      path: `${PATH}/confirm`,
      body: { tradeLicence: 'CN-1', stepUpChallengeId: CHALLENGE },
    });
  });
});
