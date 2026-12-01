// Spend requests as the console reads them (6B1): the ones waiting for
// approval (GET /v1/approvals, soonest to expire first), all of them (GET
// /v1/spend-requests, newest first) and one in full (GET
// /v1/spend-requests/{id}). The shapes are the contract's; the console only
// shows them. A request whose records failed Agent X's integrity check is
// never listed: its ID comes back in `unchecked`, which the page says.
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';

import { api, isUuid } from './api.ts';
import { t } from './text.ts';

/** A payment's status as the API sends it: here, not in payments.ts, which reads requests.ts (no import cycle). */
export type PaymentStatus =
  'SUBMISSION_PENDING' | 'SUBMITTED' | 'PROCESSING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED' | 'UNKNOWN' | 'REVERSED';

export type Status =
  | 'VALIDATING'
  | 'DENIED'
  | 'APPROVAL_REQUIRED'
  | 'APPROVED'
  | 'INSTRUCTION_READY'
  | 'HANDED_OFF'
  | 'EXPIRED'
  | 'CANCELLED';

export interface Reason {
  readonly code: string;
  readonly message: string;
}

type Decision = 'DENY' | 'REQUIRE_NEW_MANDATE' | 'REQUIRE_APPROVAL' | 'ALLOW';

interface Named {
  readonly id: string;
  readonly name: string;
}

export interface ListedRequest {
  readonly id: string;
  readonly status: Status;
  readonly decision: Decision;
  readonly reasons: readonly Reason[];
  readonly amountMinor: number;
  readonly currency: string;
  readonly agent: Named;
  /** Its name null for a supplier the organisation doesn't have: the agent named one, so it was denied (S206 V8). */
  readonly supplier: { readonly id: string; readonly name: string | null };
  readonly fundingSourceId: string;
  readonly mandateId: string | null;
  readonly bankReference: string;
  readonly changedAt: string;
  readonly expiresAt: string | null;
  /** The supplier's details changed after it was decided and were verified again: approving re-checks it. */
  readonly needsRecheck: boolean;
}

export interface RequestDetails extends ListedRequest {
  /** The agent's own words: shown as written, never trusted to decide anything. */
  readonly agentWrote: { readonly purpose: string; readonly orderReference: string };
  readonly rejection: { readonly byUserId: string; readonly at: string; readonly reason: string } | null;
  readonly voiding: { readonly at: string; readonly reasons: readonly Reason[] } | null;
  /** For one handed off, its payment, which carries how it came out; null before. */
  readonly payment: { readonly id: string; readonly status: PaymentStatus } | null;
  /**
   * What to know of where it stands now, beside its decision and never changing it (5B3c): PAYEE_NEEDS_BANK_APPROVAL
   * while it waits for the business's bank to approve its supplier, its money kept. Worked out as read.
   */
  readonly notices: readonly Reason[];
  /** True only when the notices couldn't be checked just now: an empty list then says nothing. */
  readonly noticesUnread?: true;
}

/**
 * What an approve's ask answered (SpendRequestApproveAsked): with `recheck`,
 * how it was decided and how it is weighed now; with `rejection`, the rules
 * that stop it now (decision 18), so that confirming rejects it instead.
 */
export interface ApproveAsked {
  readonly recheck: {
    readonly decidedAs: Decision;
    readonly decidedReasons: readonly Reason[];
    readonly decision: Decision;
    readonly reasons: readonly Reason[];
  } | null;
  readonly rejection: readonly (Reason & { readonly whatToDo: string })[] | null;
}

interface Page {
  readonly requests: readonly ListedRequest[];
  readonly next: string | null;
  readonly unchecked: readonly string[];
}

/** The contract's page size cap: 50 a page. */
const PAGE = 50;

/** Each list's address, and the key its answer holds the requests under. */
const LISTS = {
  waiting: { path: '/v1/approvals', key: 'waiting' },
  all: { path: '/v1/spend-requests', key: 'spendRequests' },
} as const;

type Listed = Readonly<Record<'waiting' | 'spendRequests', readonly ListedRequest[] | undefined>> &
  Omit<Page, 'requests'>;

/** A list's page query: 50 a page, after the cursor its last page gave (the brakes' lists read by it too). */
export const pageQuery = (after: string | undefined): string =>
  new URLSearchParams({ limit: String(PAGE), ...(after !== undefined && { after }) }).toString();

/** One of the two lists, a page at a time: `waiting` for approval, or `all` the organisation's. */
export function useRequestList(list: 'waiting' | 'all', organization: string) {
  return useInfiniteQuery({
    queryKey: ['requests', organization, list],
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: Page) => last.next ?? undefined,
    queryFn: async ({ pageParam }): Promise<Page> => {
      const { path, key } = LISTS[list];
      const answer = await api.get<Listed>(`${path}?${pageQuery(pageParam)}`, { organization });
      return { requests: answer[key] ?? [], next: answer.next, unchecked: answer.unchecked };
    },
  });
}

/** One request in full; asked for only by a UUID, as any other address names no request (shown as not found). */
export function useRequest(id: string, organization: string) {
  return useQuery({
    queryKey: ['requests', organization, 'one', id],
    enabled: isUuid(id),
    queryFn: () => api.get<RequestDetails>(`/v1/spend-requests/${encodeURIComponent(id)}`, { organization }),
  });
}

/** Still before hand-off, so an admin or approver may cancel it (spend-request-cancels.ts). */
export const isCancellable = (status: Status): boolean =>
  status === 'APPROVAL_REQUIRED' || status === 'APPROVED' || status === 'INSTRUCTION_READY';

/** A currency's minor digits as Intl knows them (AED: 2); none for a code it can't read (6D3a types amounts by them). */
export function knownMinorDigits(currency: string): number | undefined {
  // Intl formats any well-formed code (`XYZ` too, as 2 digits): only one it lists as a currency is known.
  if (
    typeof Intl.supportedValuesOf === 'function' &&
    !Intl.supportedValuesOf('currency').includes(currency.toUpperCase())
  ) {
    return undefined;
  }
  try {
    return new Intl.NumberFormat('en', { style: 'currency', currency }).resolvedOptions().maximumFractionDigits;
  } catch {
    return undefined;
  }
}

/** A currency's minor digits as Intl knows them (AED: 2); 2 for a code it doesn't. */
export const minorDigits = (currency: string): number => knownMinorDigits(currency) ?? 2;

/**
 * An amount as a statement shows it: `AED 2,500.00`. Built from the whole
 * and minor parts as integers, so no fils is lost to floating point. Amounts
 * are never below zero (the contract's requests are payments out).
 */
export function amountText(amountMinor: number, currency: string): string {
  const digits = minorDigits(currency);
  const scale = 10 ** digits;
  const whole = Math.floor(amountMinor / scale);
  const minor = amountMinor % scale;
  const grouped = new Intl.NumberFormat('en').format(whole);
  const fraction = digits > 0 ? '.' + String(minor).padStart(digits, '0') : '';
  return `${currency} ${grouped}${fraction}`;
}

const AT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** A time in the browser's own zone. */
export const timeText = (at: string): string => AT.format(new Date(at));

/** How long is left before `at`, in whole hours (minutes under one): `22 h`, `40 min`; none once past. */
export function leftText(
  at: string,
  now: number = Date.now(),
): { readonly hours: number } | { readonly minutes: number } | null {
  const left = new Date(at).getTime() - now;
  if (left <= 0) return null;
  const minutes = Math.floor(left / 60_000);
  return minutes >= 60 ? { hours: Math.floor(minutes / 60) } : { minutes: Math.max(minutes, 1) };
}

/** How often a page showing a time left reads the clock again: under the minute it is said in. */
const TICK_MS = 30_000;

/** Draws its caller again every TICK_MS while shown, so a time left counts down with no other change (6B1's note). */
export function useTicking(): void {
  const [, setTicks] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => {
      setTicks((ticks) => ticks + 1);
    }, TICK_MS);
    return () => {
      clearInterval(timer);
    };
  }, []);
}

/** What's left before `expiresAt`, as a waiting request's row and page say it, and a supplier's cooling-off (6D2). */
export function leftWords(expiresAt: string): string {
  const left = leftText(expiresAt);
  if (left === null) return t('approvals.left.past');
  return 'hours' in left
    ? t('approvals.left.hours', { n: String(left.hours) })
    : t('approvals.left.minutes', { n: String(left.minutes) });
}

/** The time left on a request still waiting for approval; none for any other. */
export const waitingLeft = (request: ListedRequest): string | null =>
  request.status === 'APPROVAL_REQUIRED' && request.expiresAt !== null ? leftWords(request.expiresAt) : null;
