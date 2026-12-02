// Slice 5D (plan F1, P5-3): Spare takes no idempotency key, so an answer lost
// on the way back is found by matching, never by sending again. Each test
// drives the adapter against the stub of Spare's contract.
import { FixedClock, SequentialIds } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import type { ApprovedPaymentIntent } from '../../domain/payments.ts';
import { RailUnavailable } from '../../domain/rail.ts';
import { createMemorySpareRecords, type SpareRecords } from './spare-records.ts';
import { ORG, OTHER_ORG, spareUnderTest } from './spare-setup.helper.test.ts';

const START = new Date('2026-12-01T08:00:00Z');
/** Past the adapter's wait for a send still on its way (twice its 10 s call limit). */
const PAST_IN_FLIGHT_MS = 21_000;

/** The adapter with a linked consent; an intent to its payee by a new instruction ID; and its lookup. */
async function linked(records: SpareRecords = createMemorySpareRecords()) {
  const given = { clock: new FixedClock(START), ids: new SequentialIds(), records };
  const under = await spareUnderTest(given);
  const intentOf = (amountMinor = 100_000n): ApprovedPaymentIntent => ({
    organizationId: ORG,
    instructionId: given.ids.next(),
    accountConsentId: under.linked.consentId,
    beneficiaryRef: under.linked.beneficiaryRef,
    amountMinor,
    currency: 'AED',
    paymentReference: 'INV-1',
  });
  /** The bank check's lookup, past the time a send may still be on its way (as the check runs: minutes after). */
  const lookup = (intent: ApprovedPaymentIntent, organizationId = ORG) => {
    given.clock.advanceBy(PAST_IN_FLIGHT_MS);
    return under.rail.getExecution({ organizationId, instructionId: intent.instructionId });
  };
  /** Sends the intent with Spare's answer lost after it made the debit. */
  const sentAndLost = async (intent: ApprovedPaymentIntent) => {
    under.stub.failNext('lose_answer', '/mandate/schedule');
    await expect(under.rail.submitApprovedIntent(intent)).rejects.toBeInstanceOf(RailUnavailable);
  };
  const count = (suffix: string) => under.stub.calls.filter(({ path }) => path.endsWith(suffix)).length;
  return { ...given, ...under, intentOf, lookup, sentAndLost, count };
}

describe('a lost answer found by matching (slice 5D)', () => {
  it('finds the one debit on the mandate its payee, day and amount name, claims it and reads it', async () => {
    const { stub, intentOf, lookup, sentAndLost, count } = await linked();
    const intent = intentOf();
    await sentAndLost(intent);
    const [made] = stub.bank.transactions();

    expect(await lookup(intent)).toMatchObject({
      kind: 'found',
      execution: { instructionId: intent.instructionId, paymentInstructionRef: made?.id, state: 'PROCESSING' },
    });
    // Claimed: the next lookup reads it by its record, the list not asked again.
    await lookup(intent);
    expect(count('/transactions')).toBe(1);
  });

  it('never sends an instruction again once sent: an answer lost is unknown, a refusal is the same refusal', async () => {
    const { rail, stub, intentOf, sentAndLost, count } = await linked();
    const lost = intentOf();
    await sentAndLost(lost);
    await expect(rail.submitApprovedIntent(lost)).rejects.toBeInstanceOf(RailUnavailable);
    // Never "refused, nothing made" for one Spare may have taken, whatever the intent says now.
    await expect(rail.submitApprovedIntent({ ...lost, beneficiaryRef: 'spare-payee-other' })).rejects.toBeInstanceOf(
      RailUnavailable,
    );

    const refused = intentOf();
    stub.failNext({ status: 400, code: 'failed_precondition' }, '/mandate/schedule');
    expect(await rail.submitApprovedIntent(refused)).toEqual({ kind: 'refused', code: 'failed_precondition' });
    expect(await rail.submitApprovedIntent(refused)).toEqual({ kind: 'refused', code: 'failed_precondition' });
    expect(count('/mandate/schedule')).toBe(2);
  });

  it('never guesses between two debits alike: both answers lost on the same payee, day and amount', async () => {
    const { intentOf, lookup, sentAndLost } = await linked();
    const first = intentOf();
    const second = intentOf();
    await sentAndLost(first);
    await sentAndLost(second);

    expect(await lookup(first)).toEqual({ kind: 'ambiguous', candidates: 2 });
    expect(await lookup(second)).toEqual({ kind: 'ambiguous', candidates: 2 });
  });

  it('tells debits apart by amount, and never takes one already claimed by an answer that came back', async () => {
    const { rail, stub, intentOf, lookup, sentAndLost } = await linked();
    const answered = await rail.submitApprovedIntent(intentOf(100_000n));
    if (answered.kind !== 'accepted') throw new Error('not accepted');
    const small = intentOf(100_000n);
    const large = intentOf(250_000n);
    await sentAndLost(small);
    await sentAndLost(large);
    const [, smallMade, largeMade] = stub.bank.transactions();

    expect(await lookup(large)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: largeMade?.id } });
    expect(await lookup(small)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: smallMade?.id } });
    expect(answered.execution.paymentInstructionRef).not.toBe(smallMade?.id);
  });

  it("finds nothing where Spare made nothing; Spare's refusal leaves nothing a later debit could be confused with", async () => {
    const { rail, stub, intentOf, lookup, sentAndLost } = await linked();
    const neverArrived = intentOf();
    stub.failNext('network', '/mandate/schedule');
    await expect(rail.submitApprovedIntent(neverArrived)).rejects.toBeInstanceOf(RailUnavailable);
    expect(await lookup(neverArrived)).toEqual({ kind: 'not_found' });

    const refused = intentOf(70_000n);
    stub.failNext({ status: 400, code: 'invalid_argument' }, '/mandate/schedule');
    await rail.submitApprovedIntent(refused);
    const later = intentOf(70_000n);
    await sentAndLost(later);
    // The later debit alike is listed and unclaimed: the refused one still finds nothing, never a share of it.
    expect(await lookup(refused)).toEqual({ kind: 'not_found' });
    expect(await lookup(later)).toMatchObject({ kind: 'found' });
  });

  it('never guesses while another open attempt of ours on the same terms could be the one Spare made', async () => {
    const { rail, stub, intentOf, lookup, sentAndLost } = await linked();
    const unanswered = intentOf();
    stub.failNext('network', '/mandate/schedule');
    await expect(rail.submitApprovedIntent(unanswered)).rejects.toBeInstanceOf(RailUnavailable);
    const lost = intentOf();
    await sentAndLost(lost);

    expect(await lookup(lost)).toEqual({ kind: 'ambiguous', candidates: 1 });
    expect(await lookup(unanswered)).toEqual({ kind: 'ambiguous', candidates: 1 });
  });

  it("counts a listed debit whose payee, day, amount or ID can't be read as one that could be it", async () => {
    for (const row of [
      { id: 'tx_odd', approvedAmount: 1000, executionDate: '2026-12-01' },
      { id: 'tx_odd', approvedAmount: 1000, creditorAccount: { id: 'x' }, executionDate: 'soon' },
      { id: 'tx_odd', approvedAmount: 1000.005 },
      { approvedAmount: 1000 },
      'not a row',
    ]) {
      const { stub, intentOf, lookup, sentAndLost } = await linked();
      const intent = intentOf();
      await sentAndLost(intent);
      const [made] = stub.bank.transactions();
      const listed = rowOf(stub, made?.id);
      stub.bank.listAlso(typeof row === 'string' ? row : { ...listed, ...row });

      expect(await lookup(intent)).toEqual({ kind: 'ambiguous', candidates: 2 });
    }
  });

  it('passes over a listed debit of another payee, another day or another amount', async () => {
    const { stub, intentOf, lookup, sentAndLost } = await linked();
    const intent = intentOf();
    await sentAndLost(intent);
    const [made] = stub.bank.transactions();
    const listed = rowOf(stub, made?.id);
    stub.bank.listAlso({ ...listed, id: 'tx_a', creditorAccount: { id: 'another' } });
    stub.bank.listAlso({ ...listed, id: 'tx_b', executionDate: '2026-12-02' });
    stub.bank.listAlso({ ...listed, id: 'tx_c', approvedAmount: 999.99 });

    expect(await lookup(intent)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: made?.id } });
  });

  it("is unavailable when the mandate's list can't be had or read, and another organisation finds nothing", async () => {
    const { stub, intentOf, lookup, sentAndLost } = await linked();
    const intent = intentOf();
    await sentAndLost(intent);

    expect(await lookup(intent, OTHER_ORG)).toEqual({ kind: 'not_found' });
    stub.failNext({ status: 500, code: 'internal' }, '/mandate/');
    await expect(lookup(intent)).rejects.toBeInstanceOf(RailUnavailable);
    stub.failNext({ status: 200, code: '' }, '/mandate/');
    await expect(lookup(intent)).rejects.toBeInstanceOf(RailUnavailable);
    expect(await lookup(intent)).toMatchObject({ kind: 'found' });
  });

  it('claims nothing another lookup claimed first, and sends nothing a second call for the instruction already is', async () => {
    const base = createMemorySpareRecords();
    let stale = false;
    let rivalKeep = false;
    const records: SpareRecords = {
      ...base,
      // A lookup that listed the debit before another claimed it: the claim, one step, refuses.
      instructionOfTransaction: (id) => (stale ? Promise.resolve(undefined) : base.instructionOfTransaction(id)),
      add: (kind, organizationId, key, body) =>
        rivalKeep && kind === 'attempt'
          ? Promise.resolve({ ...body, nonce: 'another call' })
          : base.add(kind, organizationId, key, body),
    };
    const { rail, stub, intentOf, lookup, sentAndLost } = await linked(records);
    const intent = intentOf();
    await sentAndLost(intent);
    const [made] = stub.bank.transactions();
    if (made === undefined) throw new Error('nothing made');
    await base.claim(ORG, 'someone-else', {
      transactionId: made.id,
      paymentRequestId: 'pr',
      amountMinor: '100000',
      currency: 'AED',
      submittedAt: START.toISOString(),
    });
    stale = true;
    await expect(lookup(intent)).rejects.toBeInstanceOf(RailUnavailable);

    rivalKeep = true;
    const before = stub.bank.transactions().length;
    await expect(rail.submitApprovedIntent(intentOf())).rejects.toBeInstanceOf(RailUnavailable);
    expect(stub.bank.transactions()).toHaveLength(before);
  });

  it('never matches a send that may still be on its way: its own answer names its debit', async () => {
    const { rail, stub, clock, intentOf, sentAndLost } = await linked();
    const intent = intentOf();
    await sentAndLost(intent);
    const right = () => rail.getExecution({ organizationId: ORG, instructionId: intent.instructionId });

    expect(await right()).toEqual({ kind: 'not_found' });
    clock.advanceBy(PAST_IN_FLIGHT_MS);
    expect(await right()).toMatchObject({
      kind: 'found',
      execution: { paymentInstructionRef: stub.bank.transactions()[0]?.id },
    });
  });

  it("waits on a debit Spare has not approved yet; one beside a clear match is another on its way, never a person's", async () => {
    const { stub, intentOf, lookup, sentAndLost } = await linked();
    const waiting = intentOf();
    await sentAndLost(waiting);
    const [made] = stub.bank.transactions();
    stub.bank.setListed(made?.id ?? '', { isApproved: false, approvedAmount: 0 });
    expect(await lookup(waiting)).toEqual({ kind: 'not_found' });

    const clear = intentOf(300_000n);
    await sentAndLost(clear);
    const [, clearMade] = stub.bank.transactions();
    expect(await lookup(clear)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: clearMade?.id } });

    // Two not approved beside no match: still not yet known; one beside an unreadable one: a person's.
    const listed = rowOf(stub, made?.id);
    stub.bank.listAlso({ ...listed, id: 'tx_unapproved', isApproved: false, approvedAmount: 0 });
    expect(await lookup(waiting)).toEqual({ kind: 'not_found' });
    stub.bank.listAlso({ id: 'tx_unreadable' });
    expect(await lookup(waiting)).toEqual({ kind: 'ambiguous', candidates: 3 });
  });

  it('reads a date-time as either day it could be: the day beside ours could be the one meant, so it is never exact', async () => {
    for (const [executionDate, expected] of [
      ['2026-12-01T00:00:00+04:00', 'found'],
      ['2026-11-30T20:00:00Z', 'ambiguous'],
      ['2026-12-01T20:00:00Z', 'ambiguous'],
      ['2026-11-29T20:00:00Z', 'not_found'],
    ] as const) {
      const { stub, intentOf, lookup, sentAndLost } = await linked();
      const intent = intentOf();
      await sentAndLost(intent);
      const [made] = stub.bank.transactions();
      stub.bank.setListed(made?.id ?? '', { executionDate });

      expect((await lookup(intent)).kind, executionDate).toBe(expected);
    }
  });

  it('believes nothing when this instruction already holds a debit other than the one Spare just named', async () => {
    const base = createMemorySpareRecords();
    const records: SpareRecords = {
      ...base,
      claim: (organizationId, instructionId, body) =>
        base.claim(organizationId, instructionId, { ...body, transactionId: 'tx_claimed_before' }),
    };
    const { rail, intentOf } = await linked(records);

    await expect(rail.submitApprovedIntent(intentOf())).rejects.toBeInstanceOf(RailUnavailable);
  });

  it("is unknown when Spare names a new debit that is already another instruction's", async () => {
    const base = createMemorySpareRecords();
    const records: SpareRecords = {
      ...base,
      claim: () => Promise.resolve({ kind: 'taken' }),
    };
    const { rail, intentOf } = await linked(records);

    await expect(rail.submitApprovedIntent(intentOf())).rejects.toBeInstanceOf(RailUnavailable);
  });
});

describe('a lost answer two admins marked paid, naming the debit (LP11)', () => {
  /** Two answers lost alike: the debits Spare made, in order, and a lookup naming one. */
  async function twoAlike() {
    const under = await linked();
    const first = under.intentOf();
    const second = under.intentOf();
    await under.sentAndLost(first);
    await under.sentAndLost(second);
    const [firstMade, secondMade] = under.stub.bank.transactions();
    if (firstMade === undefined || secondMade === undefined) throw new Error('nothing made');
    const named = (intent: ApprovedPaymentIntent, partnerRef: string) => {
      under.clock.advanceBy(PAST_IN_FLIGHT_MS);
      return under.rail.getExecution({ organizationId: ORG, instructionId: intent.instructionId, partnerRef });
    };
    return { ...under, first, second, firstMade, secondMade, named };
  }

  it('claims the debit named for the payment, and the look-alike is then matched by itself', async () => {
    const { first, second, firstMade, secondMade, named, lookup } = await twoAlike();

    expect(await named(first, firstMade.id)).toMatchObject({
      kind: 'found',
      execution: { instructionId: first.instructionId, paymentInstructionRef: firstMade.id },
    });
    // The first holds its debit now: the second's only match is the other, no rival left.
    expect(await lookup(second)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: secondMade.id } });
    // Named again, it reads the one it holds; another name is not borne out.
    expect(await named(first, firstMade.id)).toMatchObject({ kind: 'found' });
    expect(await named(first, secondMade.id)).toEqual({ kind: 'ref_mismatch' });
  });

  it("answers ref_mismatch for a debit not on the mandate, another instruction's, or another payee, day or amount", async () => {
    const { stub, first, second, firstMade, secondMade, named, lookup } = await twoAlike();
    const listed = rowOf(stub, firstMade.id);
    stub.bank.listAlso({ ...listed, id: 'tx_payee', creditorAccount: { id: 'another' } });
    stub.bank.listAlso({ ...listed, id: 'tx_day', executionDate: '2026-12-02' });
    stub.bank.listAlso({ ...listed, id: 'tx_amount', approvedAmount: 999.99 });

    for (const id of ['tx_nowhere', 'tx_payee', 'tx_day', 'tx_amount']) {
      expect(await named(first, id), id).toEqual({ kind: 'ref_mismatch' });
    }
    expect(await named(second, secondMade.id)).toMatchObject({ kind: 'found' });
    expect(await named(first, secondMade.id)).toEqual({ kind: 'ref_mismatch' });
    // Still unclaimed: matched by itself, the first finds its own.
    expect(await lookup(first)).toMatchObject({ kind: 'found', execution: { paymentInstructionRef: firstMade.id } });
  });

  it('waits on a named debit Spare has not approved yet, and reads a list it can’t have as no answer', async () => {
    const { stub, first, firstMade, named } = await twoAlike();
    stub.bank.setListed(firstMade.id, { isApproved: false, approvedAmount: 0 });
    expect(await named(first, firstMade.id)).toEqual({ kind: 'not_found' });

    stub.failNext({ status: 200, code: '' }, '/mandate/');
    await expect(named(first, firstMade.id)).rejects.toBeInstanceOf(RailUnavailable);
  });

  it('answers ref_mismatch where the claim finds the debit taken, or this instruction holding another', async () => {
    for (const taken of [true, false]) {
      const base = createMemorySpareRecords();
      const records: SpareRecords = {
        ...base,
        claim: (_organizationId, _instructionId, body) =>
          Promise.resolve(
            taken
              ? ({ kind: 'taken' } as const)
              : ({ kind: 'claimed', instruction: { ...body, transactionId: 'tx_other' } } as const),
          ),
      };
      const { stub, intentOf, sentAndLost, rail, clock } = await linked(records);
      const intent = intentOf();
      await sentAndLost(intent);
      const [made] = stub.bank.transactions();
      clock.advanceBy(PAST_IN_FLIGHT_MS);

      expect(
        await rail.getExecution({ organizationId: ORG, instructionId: intent.instructionId, partnerRef: made?.id }),
      ).toEqual({ kind: 'ref_mismatch' });
    }
  });
});

/** The stub's own list row for a transaction, for a test to vary. */
function rowOf(stub: Awaited<ReturnType<typeof linked>>['stub'], transactionId: string | undefined) {
  if (transactionId === undefined) throw new Error('nothing made');
  return stub.bank.listRow(transactionId);
}
