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
// Read in a transaction of its own, after the answer's: once the decision
// has committed, or the request was read. Source (5) and supplier (6) can't be
// read after a request (8) in one transaction without breaking ADR-006's
// lock order, and a decision must never read inside the supplier's lock for
// it (4D2d: that lock is the decisions' hot path). A notice that can't be
// read is no reason to fail what was decided or read already: the answer
// goes without it, and a warning says so.
import type { AuditTables, SignedStates } from '@agentx/core/modules/audit';
import { consentPayeesOf, type FundingSourcesTables, sourceOf } from '@agentx/core/modules/funding-sources';
import { payeeCovered } from '@agentx/core/modules/providers';
import type { SpendRequestRecord } from '@agentx/core/modules/spend-requests';
import { supplierOf, type SuppliersTables, versionOf } from '@agentx/core/modules/suppliers';
import type { ReasonCode } from '@agentx/core/shared-kernel';
import type { DatabaseTransaction } from '@agentx/platform/db';
import type { Logger } from '@agentx/platform/observability';

import type { Refused } from './refused.ts';

export type BankApprovalTables = AuditTables & FundingSourcesTables & SuppliersTables;

/** What the notice reads of a request: which it is, where it stands, and whom it pays from which account. */
type BankApprovalAsked = Pick<SpendRequestRecord, 'id' | 'status' | 'supplierId' | 'fundingSourceId'>;

/**
 * Still on its way to the bank: waiting for a person, approved, or ready for its instruction (a request moved there
 * before Tx A made it and handed it off in one step, which the hand-off still hands on).
 */
const headedToBank = ({ status }: BankApprovalAsked): boolean =>
  status === 'APPROVAL_REQUIRED' || status === 'APPROVED' || status === 'INSTRUCTION_READY';

/**
 * PAYEE_NEEDS_BANK_APPROVAL when the source's kept consent lists its payees and doesn't name the supplier's payee in
 * force; none otherwise. Its source and supplier read here (5, then 6), in the caller's transaction (withSignedStates'
 * for its organisation); the supplier only under a listed consent.
 */
export async function bankApprovalIn(
  tx: DatabaseTransaction<BankApprovalTables>,
  states: SignedStates,
  orgId: string,
  request: BankApprovalAsked,
): Promise<readonly ReasonCode[]> {
  const source = await sourceOf(tx, states, { orgId, id: request.fundingSourceId }, 'share');
  if (source.outcome !== 'found') return [];
  const { id: sourceId, accountConsentId: consentId } = source.source;
  const payees = await consentPayeesOf(tx, { orgId, sourceId, consentId });
  // None kept, or an open consent: nothing to wait for at the bank.
  if (payees === null || payees.kind === 'open') return [];
  const supplier = await supplierOf(tx, states, { orgId, id: request.supplierId }, 'share');
  if (supplier.outcome !== 'found') return [];
  const { id: supplierId, currentVersionId } = supplier.supplier;
  const version = await versionOf(tx, states, { orgId, id: currentVersionId }, supplierId);
  // No payee yet: it waits for one first (the hand-off's `payee`), never for the bank.
  if (version.outcome !== 'found' || version.version.beneficiaryRef === null) return [];
  return payeeCovered(payees, version.version.beneficiaryRef) ? [] : ['PAYEE_NEEDS_BANK_APPROVAL'];
}

/** Where a use case reads its notices: its work's transaction for the organisation, and its logger. */
export interface NoticeReading {
  readonly inOrganisation: <T>(
    orgId: string,
    correlationId: string,
    work: (tx: DatabaseTransaction<BankApprovalTables>, states: SignedStates) => Promise<T>,
  ) => Promise<T>;
  readonly logger: Logger;
}

/** A use case's refusal, answered as it is. */
const isRefused = (answer: { readonly outcome: string }): answer is Refused => answer.outcome === 'refused';

/**
 * A use case's answer with the notices of the request `requestIn` finds in it, read in a transaction of their own
 * after the answer's; none, with nothing read, for one no longer headed to the bank (ended, or handed off). A refusal
 * is answered as it is. A read that fails (busy, a statement past its limit) leaves the notices out, with a warning,
 * never the answer: it holds what was decided or read already.
 */
export async function withNotices<Found extends { readonly outcome: string }>(
  { inOrganisation, logger }: NoticeReading,
  orgId: string,
  correlationId: string,
  found: Found | Refused,
  requestIn: (found: Found) => BankApprovalAsked,
): Promise<(Found & { readonly notices: readonly ReasonCode[] }) | Refused> {
  if (isRefused(found)) return found;
  const request = requestIn(found);
  if (!headedToBank(request)) return { ...found, notices: [] };
  try {
    const notices = await inOrganisation(orgId, correlationId, (tx, states) =>
      bankApprovalIn(tx, states, orgId, request),
    );
    return { ...found, notices };
  } catch (error) {
    logger.child({ correlationId, orgId }).warn('spend_request.notices_unread', { requestId: request.id, err: error });
    return { ...found, notices: [] };
  }
}
