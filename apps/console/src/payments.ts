// Payments as the console reads them (6C1): every payment newest first, or
// one group's (GET /v1/payments?status=), the ones to follow up with the bank
// (GET /v1/payments/exceptions, BR-17) and one in full with its history (GET
// /v1/payments/{id}). The shapes are the contract's (payments.ts in the API);
// the console only shows them. A payment whose records can't be checked right
// now is never listed: its ID comes back in `unchecked`, which the page says.
// Marking an UNKNOWN payment failed (decision 38) or paid (LP11) is two
// admins': the rules for what they type, and the refusals they can meet, are
// here too.
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';

import { api, isIntegrityFailed, isUuid } from './api.ts';
import { refusalText } from './refusals.ts';
import { pageQuery, type PaymentStatus } from './requests.ts';
import { t } from './text.ts';

export type { PaymentStatus } from './requests.ts';

/** The groups a list may be filtered to, as the API's `status` takes them, in the order the filter offers them. */
export const GROUPS = ['pending', 'paid', 'failed', 'cancelled', 'unknown', 'reversed'] as const;
export type Group = (typeof GROUPS)[number];

export interface ListedPayment {
  readonly id: string;
  readonly spendRequestId: string;
  readonly status: PaymentStatus;
  readonly amountMinor: number;
  readonly currency: string;
  /** The supplier paid, by the name its details carried when the payment was handed off. */
  readonly supplier: { readonly id: string; readonly name: string };
  readonly bankReference: string;
  readonly partnerReference: string | null;
  readonly bankStatus: string | null;
  readonly rejectCode: string | null;
  /** What the bank refused it for, by the payment partner's reading of its reject code (5E3), or null. */
  readonly block: 'payer_blocked' | 'payee_blocked' | 'regulatory_block' | 'unknown_block' | null;
  readonly createdAt: string;
  readonly changedAt: string;
  /** Settled, and the bank's latest word on it says otherwise. */
  readonly contradicted: boolean;
}

/** An admin's proposal to mark a payment failed or paid, waiting for a second admin. */
export interface Proposal {
  readonly id: string;
  readonly paymentId: string;
  /** What confirming it moves the payment to: FAILED, or SUCCEEDED (paid, LP11). */
  readonly marks: 'FAILED' | 'SUCCEEDED';
  readonly evidenceRef: string;
  /** The payment partner's own ID for the payment, on a proposal to mark it paid; else null. */
  readonly partnerRef: string | null;
  readonly proposedBy: string;
  readonly status: 'OPEN' | 'WITHDRAWN' | 'CONFIRMED' | 'ENDED';
  readonly proposedAt: string;
}

export interface TimelineEntry {
  readonly at: string;
  /** What happened, as the audit log names it (`transaction.succeed`). */
  readonly what: string;
  readonly status: PaymentStatus | null;
  readonly by: { readonly type: 'user' | 'agent' | 'system'; readonly id: string };
  readonly via: string | null;
  readonly evidenceRef: string | null;
  /** The bank's own word at this step, as it gave it (5E1), else null. */
  readonly bankStatus: string | null;
  /** The bank's reject code at this step, else null. */
  readonly rejectCode: string | null;
  /** The payment partner's case reference an admin added at this step (5E2), else null. */
  readonly caseRef: string | null;
}

export interface PaymentDetails extends ListedPayment {
  /** For an UNKNOWN payment, where marking it failed or paid stands; null for any other. */
  readonly markFailed: { readonly markableFrom: string; readonly openProposal: Proposal | null } | null;
  /** The payment partner's case references for a refund or dispute, oldest first (5E2, LP9). */
  readonly caseRefs: readonly string[];
  /** Two admins marked it paid and its supplier hasn't been emailed yet: waiting for the bank's own records (LP11). */
  readonly remittanceHeld: boolean;
  /** Its newest events, oldest first. */
  readonly timeline: readonly TimelineEntry[];
  /** Whether older events were left out of `timeline`. */
  readonly earlier: boolean;
}

interface Page {
  readonly payments: readonly ListedPayment[];
  readonly next: string | null;
  readonly unchecked: readonly string[];
}

/** Which list: every payment, one group's, or the exceptions. */
export type Which = Group | 'all' | 'exceptions';

/** The list's address: the exceptions' own, or the payments' with the group asked for. */
function pathOf(which: Which, after: string | undefined): string {
  if (which === 'exceptions') return `/v1/payments/exceptions?${pageQuery(after)}`;
  const status = which === 'all' ? '' : `&${new URLSearchParams({ status: which }).toString()}`;
  return `/v1/payments?${pageQuery(after)}${status}`;
}

/** One list of the organisation's payments, a page at a time. */
export function usePaymentList(which: Which, organization: string) {
  return useInfiniteQuery({
    queryKey: ['payments', organization, which],
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last: Page) => last.next ?? undefined,
    queryFn: ({ pageParam }) => api.get<Page>(pathOf(which, pageParam), { organization }),
  });
}

/** One payment in full; asked for only by a UUID, as any other address names no payment (shown as not found). */
export function usePayment(id: string, organization: string) {
  return useQuery({
    queryKey: ['payments', organization, 'one', id],
    enabled: isUuid(id),
    queryFn: () => api.get<PaymentDetails>(`/v1/payments/${encodeURIComponent(id)}`, { organization }),
  });
}

/** The group an address's `?status=` names; every payment for none, or for anything the API doesn't take. */
export function groupIn(search: string): Group | 'all' {
  const asked = new URLSearchParams(search).get('status');
  return GROUPS.find((group) => group === asked) ?? 'all';
}

/** The bank's reference for its written statement, as the API takes it (EVIDENCE_REFERENCE): 3 to 64 of these. */
export const EVIDENCE_REFERENCE = /^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$/;
export const EVIDENCE_MOST = 64;

/** The choice each admin's request makes explicit, confirming the `mark_failed` words. */
export const MARK_FAILED_CONFIRMED = 'invoice_can_be_paid_again';

/** LP11: the choice each admin's request makes explicit, confirming the `mark_paid` words. */
export const MARK_PAID_CONFIRMED = 'counts_as_spent';

/** The payment partner's own ID for a payment, as the API takes it (PARTNER_REFERENCE): 1 to 128 visible characters. */
export const PARTNER_REFERENCE = /^[!-~]{1,128}$/;
export const PARTNER_MOST = 128;

/** The most case references a payment keeps, as the API holds it (MOST_CASE_REFERENCES). */
export const MOST_CASE_REFERENCES = 20;

/** The refusals adding a case reference can meet that the person can act on, in plain words; any other by its code. */
const CASE_REFUSALS = new Set(['CASE_REFERENCES_FULL', 'BAD_REQUEST', 'FORBIDDEN', 'NOT_FOUND']);

/** What a refusal or failure adding a case reference says: BAD_REQUEST is about the reference it sent. */
export function caseRefusal(error: unknown): string {
  if (isIntegrityFailed(error)) return t('payments.integrity');
  return refusalText(error, CASE_REFUSALS, 'payments.caseRefused', {
    BAD_REQUEST: 'payments.caseRefused.badReference',
  });
}

/** Adds the payment partner's case reference to a payment (5E2): one step, no passkey, the API's own key. */
export const addCaseReference = (paymentId: string, caseRef: string, organization: string) =>
  api.post(`/v1/payments/${encodeURIComponent(paymentId)}/case-reference`, { organization, body: { caseRef } });

/** The refusals marking a payment failed can meet that the person can act on, in plain words; any other by its code. */
const REFUSALS = new Set([
  'PAYMENT_NOT_UNKNOWN',
  'PAYMENT_TOO_RECENT',
  'FAILURE_PROPOSAL_OPEN',
  'NO_FAILURE_PROPOSAL',
  'FAILURE_PROPOSAL_TOO_RECENT',
  'FAILURE_PROPOSAL_YOURS',
  'FAILURE_PROPOSAL_GRANTED_BY_PROPOSER',
  'FAILURE_PROPOSAL_CONFIRMER_TOO_NEW',
  'FAILURE_PROPOSAL_ALONE_LOCKED',
  'PARTNER_REF_MISMATCH',
  'STEP_UP_NOT_ASKED',
  'BAD_REQUEST',
  'FORBIDDEN',
  'NOT_FOUND',
]);

/** A proposal's own words for a code: what it sent that can be refused is the bank's reference. */
const PROPOSE_WORDS = { BAD_REQUEST: 'payments.refused.badReference' } as const;

/**
 * What a refusal or failure marking a payment failed or paid says: a record that
 * failed the integrity check first (a 503, said as itself); a proposal's
 * BAD_REQUEST is about the bank's reference, any other step's isn't.
 */
export function markRefusal(error: unknown, step: 'propose' | 'approve' | 'withdraw'): string {
  if (isIntegrityFailed(error)) return t('payments.integrity');
  return refusalText(error, REFUSALS, 'payments.refused', step === 'propose' ? PROPOSE_WORDS : {});
}
