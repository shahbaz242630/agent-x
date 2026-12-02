// The licensed partner's case reference for a refund or dispute on a payment
// (Phase 5 slice 5E2; LP9, BR-17): the partner handles the case, Agent X keeps
// its reference beside the payment and in its evidence. No partner offers a
// case API (Spare and Lean have none, Phase-5 research), so one of the
// organisation's admins types it in, as the bank's reference on a failed mark.
//
// A note, never a money move: nothing about the payment changes, so one admin
// adds it in one step (`payments.case-reference`), with no passkey asked. Any
// payment of the organisation's, whatever its status: a refund or a dispute
// follows a paid one. It is kept as a sealed audit event about the payment
// (`payment.case_reference`, the payment-alert subject, the payment's ID), so
// it is read back believed only whole, from the payment's history, its details
// and its spend request's evidence (payment-reads.ts). At most
// MOST_CASE_REFERENCES a payment (CASE_REFERENCES_FULL), so its history can't
// be filled with them.
//
// Lock order (ADR-006 §6): the idempotency key, the admin's membership, the
// payment (10, `share`), then the chain head (12) as the event is recorded. The
// count is read after the record, on its own statement: a second add for the
// payment waits on the head, then counts the first, so the cap holds however
// many come at once.
import type { SignedStates } from '@agentx/core/modules/audit';
import { createAuditTrail } from '@agentx/core/modules/audit';
import { PAYMENT_ALERT_SUBJECT } from '@agentx/core/modules/outcomes';
import { transactionOf, type TransactionsTables } from '@agentx/core/modules/transactions';
import type { IdGenerator } from '@agentx/core/shared-kernel';
import { type Database, type DatabaseTransaction, type IdempotentRequest, isUnwritten } from '@agentx/platform/db';
import type { KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';

import { EVIDENCE_REFERENCE, MARKING_ROLES } from './payment-marks.ts';
import type { Refused } from './refused.ts';
import { createUseCaseWork, type SessionMember, UseCaseRefused, type UseCaseTables } from './use-case-work.ts';

export const CASE_REFERENCE_OPERATION = 'payments.case-reference';

/** The partner's case reference, as the bank's reference on a failed mark is kept: 3 to 64 of these. */
export const CASE_REFERENCE = EVIDENCE_REFERENCE;

/** The most case references a payment keeps. */
export const MOST_CASE_REFERENCES = 20;

/** The event a case reference is kept as. */
export const CASE_REFERENCE_ACTION = 'payment.case_reference';

type CaseTables = UseCaseTables & TransactionsTables;
type CaseTx = DatabaseTransaction<CaseTables>;

type Added =
  | { readonly outcome: 'added'; readonly paymentId: string; readonly caseRef: string }
  | { readonly outcome: 'conflict' }
  | { readonly outcome: 'busy' }
  | Refused;

export interface PaymentCaseReferences {
  /** `caseRef` as CASE_REFERENCE takes it: the route has checked it. */
  add(
    member: SessionMember,
    idempotent: IdempotentRequest,
    paymentId: string,
    caseRef: string,
    correlationId: string,
  ): Promise<Added>;
}

/** Refused inside the write, so its transaction ends there. */
class CaseReferenceRefused extends UseCaseRefused {}

/**
 * A payment's case references, oldest first, read from its verified events (one past the most, so a cap passed shows):
 * `tampered` when one can't be believed, its alarm raised.
 */
export async function caseReferencesOf(
  tx: Parameters<SignedStates['historyOf']>[0],
  states: SignedStates,
  orgId: string,
  transactionId: string,
): Promise<readonly string[] | 'tampered'> {
  const history = await states.historyOf(tx, orgId, {
    subjectTypes: [PAYMENT_ALERT_SUBJECT],
    subjectId: transactionId,
    actions: [CASE_REFERENCE_ACTION],
    limit: MOST_CASE_REFERENCES + 1,
    oldest: true,
  });
  if (history.outcome === 'tampered') return 'tampered';
  return history.events.flatMap(({ event }) =>
    typeof event.details.caseRef === 'string' ? [event.details.caseRef] : [],
  );
}

export function createPaymentCaseReferences({
  database,
  keys,
  ids,
  logger,
}: {
  readonly database: Database<CaseTables>;
  readonly keys: KeyProvider;
  readonly ids: IdGenerator;
  readonly logger: Logger;
}): PaymentCaseReferences {
  const work = createUseCaseWork({ database, keys, ids, logger, Refusal: CaseReferenceRefused });
  const trail = createAuditTrail({ keys, ids });

  /** The organisation's payment, verified as it stands: NOT_FOUND or INTEGRITY_FAILED otherwise. */
  const paymentIn = async (tx: CaseTx, states: SignedStates, orgId: string, id: string) => {
    const read = await transactionOf(tx, states, { orgId, id }, 'share');
    if (read.outcome === 'missing') throw new CaseReferenceRefused(404, 'NOT_FOUND');
    if (read.outcome === 'tampered') throw new CaseReferenceRefused(503, 'INTEGRITY_FAILED');
    return read.transaction;
  };

  return {
    async add(member, idempotent, paymentId, caseRef, correlationId) {
      const done = await work.write(member, idempotent, correlationId, async (tx, states) => {
        await work.memberIn(tx, states, member, MARKING_ROLES);
        const transaction = await paymentIn(tx, states, member.orgId, paymentId);
        await trail.record(tx, member.orgId, {
          actor: { type: 'user', id: member.userId },
          action: CASE_REFERENCE_ACTION,
          subject: { type: PAYMENT_ALERT_SUBJECT, id: transaction.id, version: 1 },
          details: { caseRef },
        });
        // Counted after the record, which took the head: one added at once by another is counted too.
        const kept = await caseReferencesOf(tx, states, member.orgId, transaction.id);
        if (kept === 'tampered') throw new CaseReferenceRefused(503, 'INTEGRITY_FAILED');
        if (kept.length > MOST_CASE_REFERENCES) throw new CaseReferenceRefused(409, 'CASE_REFERENCES_FULL');
        return { status: 201, resourceId: transaction.id };
      });
      if (isUnwritten(done)) return done;
      return { outcome: 'added', paymentId: done.result.resourceId, caseRef };
    },
  };
}
