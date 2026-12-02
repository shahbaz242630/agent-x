// Slice 5D (PRD Phase 5's event tests, SEC-PTR-02 to -04, on Spare's stub):
// Spare's messages are nudges, never the payment's state. Whatever order they
// come in, however late, twice or contradicting the bank, the adapter hands on
// only what a message names, and the lookup reads the bank's word. The inbox's
// own once-only keeping and the check's moves are proved end to end in
// apps/api (partner-events.db.test.ts); this proves Spare's half of it.
import { FixedClock, SequentialIds } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import type { ApprovedPaymentIntent } from '../../domain/payments.ts';
import { RailUnavailable } from '../../domain/rail.ts';
import { ORG, spareUnderTest } from './spare-setup.helper.test.ts';

const START = new Date('2026-12-01T08:00:00Z');

async function paying() {
  const clock = new FixedClock(START);
  const ids = new SequentialIds();
  const under = await spareUnderTest({ clock, ids });
  const intent: ApprovedPaymentIntent = {
    organizationId: ORG,
    instructionId: ids.next(),
    accountConsentId: under.linked.consentId,
    beneficiaryRef: under.linked.beneficiaryRef,
    amountMinor: 100_000n,
    currency: 'AED',
    paymentReference: 'INV-1',
  };
  /** The bank check's lookup, past the time a send may still be on its way. */
  const lookup = () => {
    clock.advanceBy(21_000);
    return under.rail.getExecution({ organizationId: ORG, instructionId: intent.instructionId });
  };
  /** A message about the debit, signed by Spare now; its claims for a test to change. */
  const claimsAbout = (type: string, transactionId: string, status = 'COMPLETED') => {
    const claims = under.stub.webhookClaims({
      type,
      consentId: under.linked.consentId,
      mandateTransactionId: transactionId,
    });
    return { ...claims, event: { ...claims.event, data: { status } } };
  };
  const verify = (claims: Record<string, unknown>) => {
    const { body, headers } = under.stub.deliver(claims);
    return under.rail.verifyEvent(body, headers);
  };
  return { ...under, clock, intent, lookup, claimsAbout, verify };
}

describe("Spare's messages in any order: the bank's word decides (slice 5D)", () => {
  it('a message about a debit whose answer was lost names its consent, the check then finds the debit, and the next names it', async () => {
    const { rail, stub, intent, lookup, claimsAbout, verify } = await paying();
    stub.failNext('lose_answer', '/mandate/schedule');
    await expect(rail.submitApprovedIntent(intent)).rejects.toBeInstanceOf(RailUnavailable);
    const [made] = stub.bank.transactions();
    if (made === undefined) throw new Error('nothing made');

    // Not yet ours: every payment under the consent is checked (rail map §1.8), this one's lookup matching it.
    expect(await verify(claimsAbout('mandate_transaction.processing', made.id))).toMatchObject({
      kind: 'verified',
      event: { reference: { kind: 'consent', consentId: intent.accountConsentId } },
    });
    expect(await lookup()).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: made.id } });
    expect(await verify(claimsAbout('mandate_transaction.completed', made.id))).toMatchObject({
      event: { reference: { kind: 'instruction', instructionId: intent.instructionId } },
    });
  });

  it('carries no status from a message: one saying failed after the bank paid it leaves the lookup reading paid', async () => {
    const { rail, stub, intent, lookup, claimsAbout, verify } = await paying();
    const answer = await rail.submitApprovedIntent(intent);
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    const transactionId = answer.execution.paymentInstructionRef;
    stub.bank.settle(transactionId, {
      Status: 'AcceptedCreditSettlementCompleted',
      StatusUpdateDateTime: '2026-12-01T08:02:00Z',
    });

    const late = await verify(claimsAbout('mandate_transaction.failed', transactionId, 'Rejected'));
    expect(late).toEqual({
      kind: 'verified',
      event: {
        partner: 'spare',
        dedupeKey: expect.any(String) as unknown,
        eventType: 'mandate_transaction.failed',
        reference: { kind: 'instruction', instructionId: intent.instructionId },
      },
    });
    expect(await lookup()).toMatchObject({
      kind: 'found',
      execution: { providerStatus: 'AcceptedCreditSettlementCompleted', state: 'SUCCEEDED' },
    });
  });

  it('gives a duplicate delivery the same dedupe key, and two events about one debit two keys, each naming it', async () => {
    const { rail, intent, claimsAbout, verify } = await paying();
    const answer = await rail.submitApprovedIntent(intent);
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    const transactionId = answer.execution.paymentInstructionRef;
    const once = claimsAbout('mandate_transaction.completed', transactionId);
    const newer = claimsAbout('mandate_transaction.completed', transactionId);

    const [first, again, other] = await Promise.all([verify(once), verify(once), verify(newer)]);
    if (first.kind !== 'verified' || again.kind !== 'verified' || other.kind !== 'verified') {
      throw new Error('not verified');
    }
    expect(again.event.dedupeKey).toBe(first.event.dedupeKey);
    expect(other.event.dedupeKey).not.toBe(first.event.dedupeKey);
    expect(other.event.reference).toEqual(first.event.reference);
  });

  it("refuses a message held back past Spare's five minutes, and the bank check's lookup reads the payment all the same", async () => {
    const { rail, stub, clock, intent, lookup, claimsAbout, verify } = await paying();
    const answer = await rail.submitApprovedIntent(intent);
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    const transactionId = answer.execution.paymentInstructionRef;
    const held = claimsAbout('mandate_transaction.completed', transactionId);
    stub.bank.settle(transactionId, { Status: 'AcceptedCreditSettlementCompleted' });
    clock.advanceBy(6 * 60_000);

    expect(await verify(held)).toEqual({ kind: 'refused', reason: 'stale' });
    expect(await lookup()).toMatchObject({ kind: 'found', execution: { state: 'SUCCEEDED' } });
  });

  it('refuses a message naming our debit that Spare did not sign', async () => {
    const { rail, stub, intent, claimsAbout } = await paying();
    const answer = await rail.submitApprovedIntent(intent);
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    const forged = claimsAbout('mandate_transaction.completed', answer.execution.paymentInstructionRef);
    stub.rotateWebhookKey();
    const { body, headers } = stub.deliver(forged, { alg: 'ES256', typ: 'JWT', kid: 'kid_not_spares' });

    expect(await rail.verifyEvent(body, headers)).toEqual({ kind: 'refused', reason: 'signature' });
  });
});
