// Whether a payment waits for the business's bank to approve its supplier
// (Phase 5 slice 5B3c; plan F2, P5-5; BR-13, BR-14). On the real rail a
// consent may list the payees it lets the business pay (0124); the hand-off
// leaves one to a payee the kept list doesn't name waiting, never sent, its
// money held, until the business approves a consent naming it (5B3a). The
// agent and the team are told so on every answer about the request: the
// notice PAYEE_NEEDS_BANK_APPROVAL, beside its decision and never in place of
// it (a wait, not a denial; partner, S225).
//
// Worked out each time it is read, from the kept consent payees and the
// supplier's verified payee in force, as the hand-off's own check does, and
// never written into the request's sealed record or its evidence: the
// decision stays what it was, and a consent the business approves later
// clears the notice with no change to anything sealed. None kept says
// nothing, as the hand-off makes no early check then (the bank still holds
// its consent). A record that can't be read or believed says nothing either:
// the reads below raise its alarm themselves, and the request's own read
// decides whether the answer stands.
//
// A fresh decision reads it in its own transaction, with the source and
// supplier it holds, so it still answers from that one transaction (4D2d
// P4): the kept payees before the supplier's lock, a plain read on a trip of
// its own, and the supplier's payee in force only under a listed consent.
// Any other answer reads it in a transaction of its own, after the
// request's (withNotices): source (5) and supplier (6) can't be read after a
// request (8) in one transaction without breaking ADR-006's lock order.
import type { AuditTables, SignedStates } from '@agentx/core/modules/audit';
import {
  consentPayeesOf,
  type FundingSourcesTables,
  type SourceRecord,
  sourceOf,
} from '@agentx/core/modules/funding-sources';
import { type ConsentPayees, payeeCovered } from '@agentx/core/modules/providers';
import type { SpendRequestRecord } from '@agentx/core/modules/spend-requests';
import { supplierOf, type SupplierRecord, type SuppliersTables, versionOf } from '@agentx/core/modules/suppliers';
import type { ReasonCode } from '@agentx/core/shared-kernel';
import type { DatabaseTransaction } from '@agentx/platform/db';

import type { Refused } from './refused.ts';

export type BankApprovalTables = AuditTables & FundingSourcesTables & SuppliersTables;

/** What the notice reads of a request: where it stands, and whom it pays from which account. */
type BankApprovalAsked = Pick<SpendRequestRecord, 'status' | 'supplierId' | 'fundingSourceId'>;

/** Still on its way to the bank: waiting for a person, or approved and not yet handed off. */
const headedToBank = ({ status }: BankApprovalAsked): boolean =>
  status === 'APPROVAL_REQUIRED' || status === 'APPROVED';

/** A consent that lists the payees it lets the business pay: the only kind a payment waits for the bank under. */
type ListedPayees = Extract<ConsentPayees, { readonly kind: 'listed' }>;

/**
 * The payees the source's kept consent lists, in the caller's transaction (withSignedStates' for the organisation);
 * null for none kept, an open consent, or no source: nothing to wait for at the bank. A plain read, locking nothing,
 * so a decision makes it before the supplier's lock, never inside it.
 */
export async function listedPayeesOf(
  tx: DatabaseTransaction<BankApprovalTables>,
  orgId: string,
  source: Pick<SourceRecord, 'id' | 'accountConsentId'> | null,
): Promise<ListedPayees | null> {
  if (source === null) return null;
  const payees = await consentPayeesOf(tx, { orgId, sourceId: source.id, consentId: source.accountConsentId });
  return payees?.kind === 'listed' ? payees : null;
}

/**
 * PAYEE_NEEDS_BANK_APPROVAL when the listed payees don't name the supplier's payee in force; none otherwise, or for
 * no list or no supplier. In the caller's transaction, which holds the supplier already (ADR-006: its version after
 * it); its version read only under a listed consent.
 */
export async function payeeWaitsIn(
  tx: DatabaseTransaction<BankApprovalTables>,
  states: SignedStates,
  orgId: string,
  payees: ListedPayees | null,
  supplier: Pick<SupplierRecord, 'id' | 'currentVersionId'> | null,
): Promise<readonly ReasonCode[]> {
  if (payees === null || supplier === null) return [];
  const version = await versionOf(tx, states, { orgId, id: supplier.currentVersionId }, supplier.id);
  // No payee yet: it waits for one first (the hand-off's `payee`), never for the bank.
  if (version.outcome !== 'found' || version.version.beneficiaryRef === null) return [];
  return payeeCovered(payees, version.version.beneficiaryRef) ? [] : ['PAYEE_NEEDS_BANK_APPROVAL'];
}

/** The notices kept for `request` as it stands: none for one no longer headed to the bank (ended, or handed off). */
export const noticesFor = (request: BankApprovalAsked, waits: readonly ReasonCode[]): readonly ReasonCode[] =>
  headedToBank(request) ? waits : [];

/**
 * The notices for a request still headed to the bank, its source and supplier read here (5, then 6), in the caller's
 * transaction (withSignedStates' for its organisation).
 */
export async function bankApprovalIn(
  tx: DatabaseTransaction<BankApprovalTables>,
  states: SignedStates,
  orgId: string,
  request: BankApprovalAsked,
): Promise<readonly ReasonCode[]> {
  const source = await sourceOf(tx, states, { orgId, id: request.fundingSourceId }, 'share');
  const payees = await listedPayeesOf(tx, orgId, source.outcome === 'found' ? source.source : null);
  if (payees === null) return [];
  const supplier = await supplierOf(tx, states, { orgId, id: request.supplierId }, 'share');
  return payeeWaitsIn(tx, states, orgId, payees, supplier.outcome === 'found' ? supplier.supplier : null);
}

/** A use case's work's transaction for the organisation (createUseCaseWork's `inOrganisation`). */
type InOrganisation = <T>(
  orgId: string,
  correlationId: string,
  work: (tx: DatabaseTransaction<BankApprovalTables>, states: SignedStates) => Promise<T>,
) => Promise<T>;

/** A use case's refusal, answered as it is. */
const isRefused = (answer: { readonly outcome: string }): answer is Refused => answer.outcome === 'refused';

/**
 * A use case's answer with the notices of the request `requestIn` finds in it, read in a transaction of their own
 * (`inOrganisation`, after the answer's); none, with nothing read, for one no longer headed to the bank (ended, or
 * handed off). A refusal is answered as it is.
 */
export async function withNotices<Found extends { readonly outcome: string }>(
  inOrganisation: InOrganisation,
  orgId: string,
  correlationId: string,
  found: Found | Refused,
  requestIn: (found: Found) => BankApprovalAsked,
): Promise<(Found & { readonly notices: readonly ReasonCode[] }) | Refused> {
  if (isRefused(found)) return found;
  const request = requestIn(found);
  const notices = headedToBank(request)
    ? await inOrganisation(orgId, correlationId, (tx, states) => bankApprovalIn(tx, states, orgId, request))
    : [];
  return { ...found, notices };
}
