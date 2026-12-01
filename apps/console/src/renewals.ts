// Re-approving a bank account's consent with a new list of suppliers (5B4;
// the API's funding-source-renewal-routes.ts, 5B3b): on a consent that lists
// the suppliers the bank lets the business pay, a payment to one it doesn't
// name waits, its money kept, until an admin sends a new list to the bank and
// approves it there. What the account's page reads (GET …/renewals: the
// renewals, newest first, and whom the consent in force names, `used` of
// `limit`), and the bank's page a confirmed renewal answers with, kept in this
// tab by renewal so a reload still offers it. Nothing that comes back through
// the browser is believed: the API asks the partner how it ended (refresh).
import { useQuery } from '@tanstack/react-query';

import { api, isUuid } from './api.ts';
import { SOURCE_RENEWAL_KEY } from './kept.ts';
import { sourceAt } from './sources.ts';

/** A new list sent to the bank, as the API answers it (FundingSourceRenewal). */
export interface Renewal {
  readonly id: string;
  readonly status: 'open' | 'linked' | 'rejected' | 'expired' | 'unknown';
  readonly supplierIds: readonly string[];
  readonly startedBy: string;
  readonly expiresAt: string;
  readonly createdAt: string;
  readonly settledAt: string | null;
}

/** Whom the consent in force lets the business pay: `listed` only by name, `open` anyone, `unknown` not kept. */
export interface ConsentPayees {
  readonly kind: 'listed' | 'open' | 'unknown';
  readonly limit: number | null;
  readonly used: number | null;
  readonly coveredSupplierIds: readonly string[];
}

interface Renewals {
  readonly renewals: readonly Renewal[];
  readonly consent: ConsentPayees;
}

/** A source's renewals' address: GET lists them, POST asks for one (its `/confirm` sends it, once stepped up). */
export const renewalsAt = (sourceId: string): string => `${sourceAt(sourceId)}/renewals`;

/** One source's renewals and the consent in force; asked for only by a UUID. */
export function useRenewals(sourceId: string, organization: string) {
  return useQuery({
    queryKey: ['sources', organization, 'renewals', sourceId],
    enabled: isUuid(sourceId),
    queryFn: () => api.get<Renewals>(renewalsAt(sourceId), { organization }),
  });
}

/** Whether a confirm's address is a renewal's: its refusals are said in the account's words. */
export const isRenewalConfirm = (path: string): boolean =>
  /^\/v1\/funding-sources\/[^/]+\/renewals\/confirm$/.test(path);

/** A renewal sent to the bank: its ID, the bank's page, and when the partner stops waiting. */
export interface AtBank {
  readonly id: string;
  readonly authoriseUrl: string;
  readonly expiresAt: string;
}

/** What a renewal's confirm answered, if it is one: `{ renewal, authoriseUrl }`. */
export function atBankIn(answer: unknown): AtBank | undefined {
  if (typeof answer !== 'object' || answer === null || !('authoriseUrl' in answer) || !('renewal' in answer)) {
    return undefined;
  }
  const { authoriseUrl, renewal } = answer;
  if (typeof authoriseUrl !== 'string' || typeof renewal !== 'object' || renewal === null) return undefined;
  if (!('id' in renewal) || typeof renewal.id !== 'string' || !isUuid(renewal.id)) return undefined;
  if (!('expiresAt' in renewal) || typeof renewal.expiresAt !== 'string') return undefined;
  return { id: renewal.id, authoriseUrl, expiresAt: renewal.expiresAt };
}

/** Keeps a renewal's bank page over a reload. Storage blocked: it is shown once, where it was confirmed. */
export function keepBankPage(atBank: AtBank): void {
  try {
    sessionStorage.setItem(SOURCE_RENEWAL_KEY + atBank.id, atBank.authoriseUrl);
  } catch {
    // Nothing kept: the confirm's answer showed it.
  }
}

/** A renewal's bank page kept in this tab, or none (another tab's, storage cleared or blocked). */
export function bankPageOf(renewalId: string): string | undefined {
  try {
    return sessionStorage.getItem(SOURCE_RENEWAL_KEY + renewalId) ?? undefined;
  } catch {
    return undefined;
  }
}

/** Forgets a renewal's bank page: it has ended, so nothing can come of it. */
export function forgetBankPage(renewalId: string): void {
  try {
    sessionStorage.removeItem(SOURCE_RENEWAL_KEY + renewalId);
  } catch {
    // Storage blocked: nothing was kept.
  }
}
