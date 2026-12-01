import { generateKeyPairSync } from 'node:crypto';

import { FixedClock, SequentialIds } from '@agentx/testing';
import { describe, expect, it } from 'vitest';

import { holdsAnIban } from '../../domain/account-numbers.ts';
import { type ApprovedPaymentIntent, paymentStateOf } from '../../domain/payments.ts';
import { RailUnavailable } from '../../domain/rail.ts';
import { NOT_SENT } from './spare-payments.ts';
import { createMemorySpareRecords, type SpareRecords } from './spare-records.ts';
import {
  NAME_CHECKS,
  OPENING,
  ORG,
  OTHER_ORG,
  PAYEE,
  spareOnStub,
  spareUnderTest,
  TERMS,
} from './spare-setup.helper.test.ts';
import { STUB_PAGES } from './spare-stub.helper.test.ts';

const START = new Date('2026-12-01T08:00:00Z');
const setUp = (more: Partial<Parameters<typeof spareOnStub>[0]> = {}) => ({
  clock: new FixedClock(START),
  ids: new SequentialIds(),
  ...more,
});

/** The adapter with a linked consent, and an intent to its payee by a new instruction ID. */
async function linkedRail(more: Partial<Parameters<typeof spareOnStub>[0]> = {}) {
  const given = setUp(more);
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
  return { ...given, ...under, intentOf };
}

const schedules = (calls: readonly { path: string }[]) =>
  calls.filter(({ path }) => path === '/mandate/schedule').length;

describe("Spare's adapter: what it says it can do, and who it is", () => {
  it('takes no payment key, payees by pass-through only, gives no stable payee identity and renews no payee list yet', async () => {
    const { rail } = spareOnStub(setUp());

    expect(await rail.capabilities()).toEqual({
      idempotentSubmission: false,
      beneficiaryRoutes: ['pass_through'],
      stablePayeeIdentity: false,
      consentRenewal: false,
    });
    expect(rail.identity).toEqual({
      partner: 'spare',
      legalEntityId: 'SPARE-STUB-ENTITY',
      licenceRef: 'SPARE-STUB-LICENCE',
    });
    expect(rail.authoriseOrigin).toBe(STUB_PAGES);
    expect(rail.formOrigin).toMatch(/\.invalid$/);
  });

  it('refuses a signing key that is not an EC P-256 private key, and terms Spare would refuse', () => {
    const wrongKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey;
    expect(() => spareOnStub(setUp({ options: { signingKey: wrongKey } }))).toThrow(RangeError);
    for (const terms of [
      { ...TERMS, currency: 'USD' },
      { ...TERMS, maxPeriodMinor: TERMS.maxPaymentMinor },
      { ...TERMS, maxPeriodPayments: 0 },
      { ...TERMS, days: 0 },
      { ...TERMS, purpose: 'goods' },
    ]) {
      expect(() => spareOnStub(setUp({ options: { terms } }))).toThrow(RangeError);
    }
  });
});

describe("linking an account through Spare's hosted page (research §2, §3)", () => {
  it('asks for a variable on-demand consent naming the payees, with our link ID and the configured terms', async () => {
    const { rail, stub } = spareOnStub(setUp());

    const session = await rail.startSourceLinkWith({ organizationId: ORG, linkId: 'link-1' }, [
      { beneficiaryRef: 'payee-1', payee: PAYEE },
      { beneficiaryRef: 'payee-2', payee: { name: 'Other', iban: 'AE46 0090 0000 0012 3456 789' } },
    ]);

    const sent = JSON.parse(stub.calls.find(({ path }) => path === '/payment-requests')?.body ?? '{}') as Record<
      string,
      unknown
    >;
    expect(sent).toMatchObject({
      type: 'VariableOnDemand',
      merchantReference: 'link-1',
      purpose: 'GDS',
      creditorAccount: { schemeName: 'IBAN', identification: PAYEE.iban, name: PAYEE.name },
      additionalCreditorAccounts: [{ identification: 'AE460090000000123456789' }],
      instructions: {
        periodicSchedule: {
          frequency: 'Month',
          startDate: '2026-12-01',
          endDate: '2027-12-01',
          maxAmount: { amount: '50000.00', currency: 'AED' },
          controls: {
            maxCumulativeAmountPerPeriod: { amount: '200000.00', currency: 'AED' },
            maxCumulativeNumberOfPaymentsPerPeriod: 100,
          },
        },
      },
    });
    expect(session).toEqual({
      linkId: 'link-1',
      sessionRef: expect.stringMatching(/^pr_/) as string,
      authoriseUrl: `${STUB_PAGES}/pis/${session.sessionRef}`,
      expiresAt: new Date(START.getTime() + 30 * 60_000),
    });
  });

  it('names the opening creditor before the business has a payee, and asks Spare once for the same link ID', async () => {
    const { rail, stub } = spareOnStub(setUp());

    const first = await rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });
    const again = await rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });

    expect(again).toEqual(first);
    const created = stub.calls.filter(({ path }) => path === '/payment-requests');
    expect(created).toHaveLength(1);
    expect(JSON.parse(created[0]?.body ?? '{}')).toMatchObject({ creditorAccount: { identification: OPENING.iban } });
  });

  it('refuses more payees than a consent takes, and a link ID that is not ours to give', async () => {
    const { rail, stub } = spareOnStub(setUp());
    const eleven = Array.from({ length: 11 }, (_, at) => ({ beneficiaryRef: `p${String(at)}`, payee: PAYEE }));

    await expect(rail.startSourceLinkWith({ organizationId: ORG, linkId: 'link-1' }, eleven)).rejects.toThrow(
      RangeError,
    );
    await expect(rail.startSourceLink({ organizationId: ORG, linkId: 'has space' })).rejects.toThrow(RangeError);
    expect(stub.calls).toHaveLength(0);
  });

  it("never sends a person to a page that isn't Spare's own, nor keeps an answer it can't read", async () => {
    for (const redirectUrl of [
      'https://evil.invalid/pis/1',
      'http://pages.spare-stub.invalid/pis/1',
      'javascript:alert(1)',
      7,
    ]) {
      const { rail, stub } = spareOnStub(
        setUp({
          options: {
            fetch: async (url, init) => {
              const answer = await stub.fetch(url, init);
              if (!url.endsWith('/payment-requests')) return answer;
              const body = (await answer.json()) as { data: Record<string, unknown> };
              return new Response(JSON.stringify({ data: { ...body.data, redirectUrl } }), { status: 200 });
            },
          },
        }),
      );
      await expect(rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' })).rejects.toBeInstanceOf(
        RailUnavailable,
      );
      expect(await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' })).toEqual({
        kind: 'refused',
        reason: 'unknown',
      });
    }
  });

  it('confirms a link server to server: waiting, then linked, with the consent read and no account number', async () => {
    const { rail, stub } = spareOnStub(setUp());
    const session = await rail.startSourceLinkWith({ organizationId: ORG, linkId: 'link-1' }, [
      { beneficiaryRef: 'payee-1', payee: PAYEE },
    ]);

    expect(await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' })).toEqual({ kind: 'waiting' });
    const consentId = stub.bank.approve(session.sessionRef);
    const outcome = await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' });

    expect(outcome).toEqual({
      kind: 'linked',
      source: {
        organizationId: ORG,
        externalRef: session.sessionRef,
        accountConsentId: consentId,
        replacesConsentId: null,
        availability: 'ACTIVE',
        consentStatus: 'Authorized',
        statusChangedAt: START,
        consentExpiresAt: new Date('2027-10-01T00:00:00.000Z'),
        controls: {
          currency: 'AED',
          period: 'month',
          maxPaymentMinor: 5_000_000n,
          maxPeriodMinor: 20_000_000n,
          maxPeriodPayments: 100,
        },
        payees: { kind: 'listed', limit: 10, beneficiaryRefs: ['payee-1'] },
        summary: { holderName: 'Jasmine Trading LLC', accountType: 'retail', currency: 'AED', hint: 'AE…6789' },
      },
    });
    expect(
      holdsAnIban(JSON.stringify(outcome, (_, value: unknown) => (typeof value === 'bigint' ? String(value) : value))),
    ).toBe(false);
  });

  it('reads a link the bank still waits on, refused, or expired; and a link it never started as none', async () => {
    const { rail, stub } = spareOnStub(setUp());
    const ask = (linkId: string) => rail.confirmSourceLink({ organizationId: ORG, linkId });
    const waiting = await rail.startSourceLink({ organizationId: ORG, linkId: 'waiting' });
    const rejected = await rail.startSourceLink({ organizationId: ORG, linkId: 'rejected' });
    const expired = await rail.startSourceLink({ organizationId: ORG, linkId: 'expired' });
    stub.bank.approve(waiting.sessionRef, { status: 'AwaitingAuthorization' });
    stub.bank.approve(rejected.sessionRef, { status: 'Rejected' });
    stub.bank.approve(expired.sessionRef, { status: 'Expired' });
    const retried = await rail.startSourceLink({ organizationId: ORG, linkId: 'retried' });
    stub.bank.approve(retried.sessionRef, { status: 'Rejected' });
    stub.bank.approve(retried.sessionRef, { status: 'AwaitingAuthorization' });

    expect(await ask('waiting')).toEqual({ kind: 'waiting' });
    expect(await ask('rejected')).toEqual({ kind: 'refused', reason: 'rejected' });
    expect(await ask('expired')).toEqual({ kind: 'refused', reason: 'expired' });
    expect(await ask('never')).toEqual({ kind: 'refused', reason: 'unknown' });
    expect(await ask('retried')).toEqual({ kind: 'waiting' });
    expect(await rail.confirmSourceLink({ organizationId: OTHER_ORG, linkId: 'waiting' })).toEqual({
      kind: 'refused',
      reason: 'unknown',
    });
  });

  it('reads a link with no consent after its wait as expired', async () => {
    const given = setUp();
    const { rail } = spareOnStub(given);
    await rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });

    given.clock.advanceBy(30 * 60_000);

    expect(await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' })).toEqual({
      kind: 'refused',
      reason: 'expired',
    });
  });

  it('reads a source by its reference, for its own organisation only, its status change seen when it moves', async () => {
    const { clock, rail, stub, linked } = await linkedRail();
    const ref = { organizationId: ORG, externalRef: linked.source.externalRef };

    expect(await rail.getSourceState(ref)).toEqual({ kind: 'found', source: linked.source });
    expect(await rail.getSourceState({ ...ref, organizationId: OTHER_ORG })).toEqual({ kind: 'not_found' });

    clock.advanceBy(60_000);
    stub.bank.setConsent(linked.consentId, 'Suspended');
    const suspended = await rail.getSourceState(ref);
    clock.advanceBy(60_000);
    const later = await rail.getSourceState(ref);

    expect(suspended).toMatchObject({
      source: { availability: 'SUSPENDED', statusChangedAt: new Date(START.getTime() + 60_000) },
    });
    expect(later).toEqual(suspended);
    stub.bank.setConsent(linked.consentId, 'Finished');
    expect(await rail.getSourceState(ref)).toMatchObject({
      source: { availability: 'UNAVAILABLE', consentStatus: 'Finished' },
    });
  });

  it("can't read a consent with a status Spare doesn't name, no account holder, or another consent's answer", async () => {
    const { rail, stub, linked } = await linkedRail();
    const ref = { organizationId: ORG, externalRef: linked.source.externalRef };

    stub.bank.setConsent(linked.consentId, 'Authorised');
    await expect(rail.getSourceState(ref)).rejects.toBeInstanceOf(RailUnavailable);

    const noHolder = spareOnStub(setUp());
    const session = await noHolder.rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });
    noHolder.stub.bank.approve(session.sessionRef, { debtorName: '' });
    await expect(noHolder.rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' })).rejects.toBeInstanceOf(
      RailUnavailable,
    );

    stub.failNext({ status: 404, code: 'not_found' }, '/consent/payment/');
    await expect(rail.getSourceState(ref)).rejects.toBeInstanceOf(RailUnavailable);
  });

  it("hints a masked account as far as it's shown, and takes the asked consent's end where Spare gives none", async () => {
    const { rail, stub } = spareOnStub(setUp());
    const session = await rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });
    stub.bank.approve(session.sessionRef, { debtorIdentification: 'AE07****3456', expiresAt: null });

    const outcome = await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' });

    expect(outcome).toMatchObject({
      kind: 'linked',
      source: {
        summary: { hint: '…3456' },
        consentExpiresAt: new Date('2027-12-01T08:00:00.000Z'),
        payees: { beneficiaryRefs: [] },
      },
    });
  });

  it('is unavailable when Spare cannot be asked how a link ended', async () => {
    const { rail, stub } = spareOnStub(setUp());
    await rail.startSourceLink({ organizationId: ORG, linkId: 'link-1' });

    stub.failNext({ status: 503, code: 'unavailable' }, '/consent');
    await expect(rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' })).rejects.toBeInstanceOf(
      RailUnavailable,
    );
  });
});

describe("registering a payee: Spare's name check (research §6, plan F8)", () => {
  const register = (rail: ReturnType<typeof spareOnStub>['rail'], iban: string, registrationId = 'reg-1') =>
    rail.registerBeneficiary({
      route: 'pass_through',
      organizationId: ORG,
      registrationId,
      payee: { name: 'Jasmine', iban },
    });

  it('registers a payee of its own reference, with the name check, the masked name and the hint', async () => {
    const { rail } = spareOnStub(setUp());

    expect(await register(rail, PAYEE.iban)).toEqual({
      kind: 'registered',
      beneficiary: {
        organizationId: ORG,
        registrationId: 'reg-1',
        beneficiaryRef: expect.stringMatching(/^spare-payee-/) as string,
        payeeIdentity: null,
        nameCheck: 'match',
        maskedName: 'JAS*** AI*** FZ***',
        hint: 'AE…3456',
        registeredAt: START,
      },
    });
  });

  it('reads each result Spare gives, a 204 or a request it calls wrong as invalid details, a blocked account as blocked', async () => {
    const ibans = ['AE460090000000123456789', 'AE370330000019101801798', 'AE070331234567890123456'];
    const cases = [
      [{ result: 'PROBABLE' }, { kind: 'registered', beneficiary: { nameCheck: 'partial', maskedName: null } }],
      [{ result: 'REVIEW' }, { kind: 'registered', beneficiary: { nameCheck: 'partial' } }],
      [{ result: 'NO_MATCH' }, { kind: 'registered', beneficiary: { nameCheck: 'no_match' } }],
      [{ result: 'ERROR' }, { kind: 'registered', beneficiary: { nameCheck: 'unavailable' } }],
      [
        { result: 'MATCH', accountStatus: 'Blocked' },
        { kind: 'refused', reason: 'account_blocked' },
      ],
      ['none', { kind: 'refused', reason: 'invalid_details' }],
    ] as const;
    for (const [fixture, outcome] of cases) {
      const { rail } = spareOnStub(setUp({ nameChecks: { [ibans[0] ?? '']: fixture } }));
      expect(await register(rail, ibans[0] ?? '')).toMatchObject(outcome);
    }
    const { rail, stub } = spareOnStub(setUp({ nameChecks: NAME_CHECKS }));
    stub.failNext({ status: 400, code: 'invalid_argument' }, '/verifications');
    expect(await register(rail, ibans[1] ?? '')).toEqual({ kind: 'refused', reason: 'invalid_details' });
    stub.failNext({ status: 404, code: 'not_found' }, '/verifications');
    expect(await register(rail, ibans[2] ?? '', 'reg-2')).toEqual({ kind: 'refused', reason: 'invalid_details' });
  });

  it('answers the same registration ID from its record, asking Spare once; another organisation finds none', async () => {
    const { rail, stub } = spareOnStub(setUp());
    const first = await register(rail, PAYEE.iban);

    expect(await register(rail, 'AE460090000000123456789')).toEqual(first);
    expect(await rail.getBeneficiaryState({ organizationId: ORG, registrationId: 'reg-1' })).toEqual(first);
    expect(await rail.getBeneficiaryState({ organizationId: OTHER_ORG, registrationId: 'reg-1' })).toEqual({
      kind: 'refused',
      reason: 'unknown',
    });
    expect(stub.calls.filter(({ path }) => path === '/verifications/beneficiary')).toHaveLength(1);
  });

  it('is unavailable when Spare fails or answers nothing readable, and keeps nothing for it', async () => {
    const { rail, stub } = spareOnStub(setUp());

    stub.failNext({ status: 500, code: 'internal' }, '/verifications');
    await expect(register(rail, PAYEE.iban)).rejects.toBeInstanceOf(RailUnavailable);
    const slow = spareOnStub(setUp({ options: { callTimeoutMs: 20 } }));
    slow.stub.failNext('hang', '/verifications');
    await expect(register(slow.rail, PAYEE.iban)).rejects.toBeInstanceOf(RailUnavailable);
    expect(await rail.getBeneficiaryState({ organizationId: ORG, registrationId: 'reg-1' })).toEqual({
      kind: 'refused',
      reason: 'unknown',
    });
    const unreadable = spareOnStub(
      setUp({
        options: {
          fetch: async (url, init) =>
            url.endsWith('/beneficiary') ? new Response('{"data":[1]}') : unreadable.stub.fetch(url, init),
        },
      }),
    );
    await expect(register(unreadable.rail, PAYEE.iban)).rejects.toBeInstanceOf(RailUnavailable);
  });

  it('has no hosted form, and takes only our own registration IDs', async () => {
    const { rail } = spareOnStub(setUp());

    await expect(
      rail.registerBeneficiary({ route: 'hosted', organizationId: ORG, registrationId: 'reg-1' }),
    ).rejects.toThrow(RangeError);
    await expect(register(rail, PAYEE.iban, 'x'.repeat(41))).rejects.toThrow(RangeError);
  });
});

describe('paying through Spare: a debit on the mandate (research §3, §4)', () => {
  it('schedules the debit, signed, on the mandate for today in the UAE, in Spare’s amount form', async () => {
    const { rail, stub, intentOf, clock } = await linkedRail();
    clock.advanceBy(13 * 3_600_000);
    const intent = intentOf(12_550n);

    const answer = await rail.submitApprovedIntent(intent);

    const sent = JSON.parse(stub.calls.find(({ path }) => path === '/mandate/schedule')?.body ?? '{}') as Record<
      string,
      unknown
    >;
    expect(sent).toEqual({
      amount: { amount: '125.50', currency: 'AED' },
      creditorAccountId: expect.stringMatching(/^ba_/) as string,
      executionDate: '2026-12-02',
      mandateId: expect.stringMatching(/^mdt_/) as string,
    });
    expect(answer).toEqual({
      kind: 'accepted',
      execution: {
        organizationId: ORG,
        instructionId: intent.instructionId,
        paymentInstructionRef: expect.stringMatching(/^tx_/) as string,
        providerStatus: 'Pending',
        state: 'PROCESSING',
        rail: null,
        rejectCode: null,
        noDebitProven: false,
        statusChangedAt: clock.now(),
        amountMinor: 12_550n,
        currency: 'AED',
      },
    });
  });

  it("refuses with Spare's code where it refused before making anything", async () => {
    const { rail, stub, intentOf } = await linkedRail();

    expect(await rail.submitApprovedIntent(intentOf(TERMS.maxPaymentMinor + 1n))).toEqual({
      kind: 'refused',
      code: 'failed_precondition',
    });
    stub.failNext({ status: 400, code: 'invalid_argument' }, '/mandate');
    expect(await rail.submitApprovedIntent(intentOf())).toEqual({ kind: 'refused', code: 'invalid_argument' });
  });

  it('never knows, and never sends again, after no answer, a 5xx, a 409, a 429 or an answer lost', async () => {
    for (const failure of [
      'network',
      'lose_answer',
      { status: 500, code: 'internal' },
      { status: 409, code: 'already_exists' },
      { status: 409, code: 'failed_precondition' },
      { status: 429, code: 'invalid_argument' },
      { status: 403, code: 'invalid_argument' },
      { status: 403, code: 'failed_precondition' },
      { status: 404, code: 'invalid_argument' },
      { status: 404, code: 'failed_precondition' },
      { status: 408, code: 'invalid_argument' },
      { status: 408, code: 'failed_precondition' },
      { status: 429, code: 'resource_exhausted' },
      { status: 403, code: 'permission_denied' },
    ] as const) {
      const { rail, stub, intentOf } = await linkedRail();
      stub.failNext(failure, '/mandate');
      const intent = intentOf();

      await expect(rail.submitApprovedIntent(intent)).rejects.toBeInstanceOf(RailUnavailable);
      expect(schedules(stub.calls)).toBe(1);
    }
  });

  it('never knows after a timeout, or a 2xx with no transaction it can find again', async () => {
    const slow = await linkedRail({ options: { callTimeoutMs: 20 } });
    slow.stub.failNext('hang', '/mandate');
    await expect(slow.rail.submitApprovedIntent(slow.intentOf())).rejects.toBeInstanceOf(RailUnavailable);

    // A 200 whose body names no transaction: Spare took it, but nothing can find it again.
    const odd = await linkedRail();
    odd.stub.failNext({ status: 200, code: '' }, '/mandate');
    await expect(odd.rail.submitApprovedIntent(odd.intentOf())).rejects.toBeInstanceOf(RailUnavailable);
  });

  it('refuses, sending nothing, an intent it cannot send: no linked consent, a payee not in it, an amount Spare can’t say', async () => {
    const { rail, stub, intentOf } = await linkedRail();
    const before = stub.calls.length;

    expect(await rail.submitApprovedIntent({ ...intentOf(), accountConsentId: 'con_other' })).toEqual({
      kind: 'refused',
      code: NOT_SENT.consent,
    });
    expect(await rail.submitApprovedIntent({ ...intentOf(), organizationId: OTHER_ORG })).toEqual({
      kind: 'refused',
      code: NOT_SENT.consent,
    });
    expect(await rail.submitApprovedIntent({ ...intentOf(), beneficiaryRef: 'spare-payee-other' })).toEqual({
      kind: 'refused',
      code: NOT_SENT.payee,
    });
    expect(await rail.submitApprovedIntent({ ...intentOf(), beneficiaryRef: 'constructor' })).toEqual({
      kind: 'refused',
      code: NOT_SENT.payee,
    });
    expect(await rail.submitApprovedIntent({ ...intentOf(), currency: 'USD' })).toEqual({
      kind: 'refused',
      code: NOT_SENT.amount,
    });
    expect(stub.calls).toHaveLength(before);
  });

  it('finds the mandate when Spare makes it after the link, and refuses while there is none', async () => {
    const given = setUp();
    const { rail, stub } = spareOnStub(given);
    const registered = await rail.registerBeneficiary({
      route: 'pass_through',
      organizationId: ORG,
      registrationId: 'reg-1',
      payee: PAYEE,
    });
    if (registered.kind !== 'registered') throw new Error('not registered');
    const { beneficiaryRef } = registered.beneficiary;
    const session = await rail.startSourceLinkWith({ organizationId: ORG, linkId: 'link-1' }, [
      { beneficiaryRef, payee: PAYEE },
    ]);
    const consentId = stub.bank.approve(session.sessionRef, { withMandate: false });
    await rail.confirmSourceLink({ organizationId: ORG, linkId: 'link-1' });
    const intent = (instructionId: string): ApprovedPaymentIntent => ({
      organizationId: ORG,
      instructionId,
      accountConsentId: consentId,
      beneficiaryRef,
      amountMinor: 100n,
      currency: 'AED',
      paymentReference: 'INV-1',
    });

    expect(await rail.submitApprovedIntent(intent('ins-1'))).toEqual({ kind: 'refused', code: NOT_SENT.mandate });
    stub.bank.mandate(consentId);
    expect((await rail.submitApprovedIntent(intent('ins-2'))).kind).toBe('accepted');
    expect((await rail.submitApprovedIntent(intent('ins-3'))).kind).toBe('accepted');
    expect(stub.calls.filter(({ path }) => path.endsWith('/reconciliation'))).toHaveLength(3);
  });

  it('answers an instruction already at Spare from its record, never scheduling it twice', async () => {
    const { rail, stub, intentOf } = await linkedRail();
    const intent = intentOf();

    const first = await rail.submitApprovedIntent(intent);
    const again = await rail.submitApprovedIntent(intent);

    expect(again).toEqual(first);
    expect(schedules(stub.calls)).toBe(1);
  });
});

describe("reading a payment's state through Spare (research §4)", () => {
  /** A payment accepted at the stub, and its transaction's ID. */
  async function accepted() {
    const under = await linkedRail();
    const intent = under.intentOf();
    const answer = await under.rail.submitApprovedIntent(intent);
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    const lookup = () => under.rail.getExecution({ organizationId: ORG, instructionId: intent.instructionId });
    return { ...under, intent, transactionId: answer.execution.paymentInstructionRef, lookup };
  }

  it('reads the transaction until its payment exists: on its way, or a FAILED that proves nothing (UNKNOWN)', async () => {
    const { stub, transactionId, lookup } = await accepted();

    expect(await lookup()).toMatchObject({
      kind: 'found',
      execution: { providerStatus: 'Pending', state: 'PROCESSING' },
    });
    stub.bank.setTransaction(transactionId, 'FAILED');
    const failed = await lookup();
    if (failed.kind !== 'found') throw new Error('not found');
    expect(failed.execution).toMatchObject({ providerStatus: 'Rejected', state: 'UNKNOWN', noDebitProven: false });
    expect(paymentStateOf(failed.execution)).toBe('UNKNOWN');
  });

  it("reads the bank's answer once there is a payment: its status, rail, reject code and time", async () => {
    const { stub, transactionId, lookup } = await accepted();

    stub.bank.settle(transactionId, { Status: 'AcceptedWithoutPosting', StatusUpdateDateTime: '2026-12-01T08:01:00Z' });
    expect(await lookup()).toMatchObject({
      execution: {
        providerStatus: 'AcceptedWithoutPosting',
        state: 'PROCESSING',
        rail: null,
        statusChangedAt: new Date('2026-12-01T08:01:00Z'),
      },
    });
    stub.bank.settle(transactionId, { Status: 'AcceptedWithoutPosting', PaymentRail: 'AANI' });
    expect(await lookup()).toMatchObject({ execution: { state: 'SUCCEEDED', rail: 'AANI', statusChangedAt: START } });
    stub.bank.settle(transactionId, { Status: 'AcceptedCreditSettlementCompleted' });
    expect(await lookup()).toMatchObject({ execution: { state: 'SUCCEEDED' } });
    stub.bank.settle(transactionId, {
      Status: 'Rejected',
      RejectReasonCode: [{ Code: 'AANI.AM04', Description: 'funds' }],
    });
    expect(await lookup()).toMatchObject({
      execution: { state: 'UNKNOWN', rejectCode: 'AANI.AM04', noDebitProven: false },
    });
    stub.bank.settle(transactionId, { Status: 'Rejected', RejectReasonCode: [] });
    expect(await lookup()).toMatchObject({ execution: { rejectCode: null } });
  });

  it("is unavailable for a status the standard doesn't name, a transaction Spare doesn't list, or no answer", async () => {
    const { stub, transactionId, lookup } = await accepted();

    stub.bank.settle(transactionId, { Status: 'Settled' });
    await expect(lookup()).rejects.toBeInstanceOf(RailUnavailable);
    stub.failNext({ status: 502, code: '' }, '/payments');
    await expect(lookup()).rejects.toBeInstanceOf(RailUnavailable);
    stub.failNext({ status: 404, code: 'not_found' }, '/payment-requests');
    await expect(lookup()).rejects.toBeInstanceOf(RailUnavailable);

    const lost = await accepted();
    lost.stub.failNext({ status: 200, code: '' }, '/payment-requests');
    await expect(lost.lookup()).rejects.toBeInstanceOf(RailUnavailable);
  });

  it("names our instruction when Spare's webhook names the payment's mandate transaction", async () => {
    const { rail, stub, intent, transactionId, linked } = await accepted();
    const { body, headers } = stub.deliver(
      stub.webhookClaims({
        type: 'mandate_transaction.completed',
        consentId: linked.consentId,
        mandateTransactionId: transactionId,
      }),
    );

    expect(await rail.verifyEvent(body, headers)).toMatchObject({
      kind: 'verified',
      event: { reference: { kind: 'instruction', instructionId: intent.instructionId } },
    });
  });

  it("finds nothing for an instruction never given, or another organisation's", async () => {
    const { rail, intent } = await accepted();

    expect(await rail.getExecution({ organizationId: ORG, instructionId: 'never' })).toEqual({ kind: 'not_found' });
    expect(await rail.getExecution({ organizationId: OTHER_ORG, instructionId: intent.instructionId })).toEqual({
      kind: 'not_found',
    });
  });
});

describe('what the adapter keeps (ADR-014 §3)', () => {
  it('keeps no IBAN or account number in any record, whatever it was given', async () => {
    const memory = createMemorySpareRecords();
    const written: unknown[] = [];
    const watched: SpareRecords = {
      ...memory,
      add: (kind, organizationId, key, body) => {
        written.push(key, body);
        return memory.add(kind, organizationId, key, body);
      },
      putConsent: (organizationId, consentId, body) => {
        written.push(consentId, body);
        return memory.putConsent(organizationId, consentId, body);
      },
    };
    const { rail, intentOf, stub, linked } = await linkedRail({ records: watched });
    const answer = await rail.submitApprovedIntent(intentOf());
    if (answer.kind !== 'accepted') throw new Error('not accepted');
    stub.bank.setConsent(linked.consentId, 'Suspended');
    await rail.getSourceState({ organizationId: ORG, externalRef: linked.source.externalRef });

    const kept = JSON.stringify(written);
    expect(written.length).toBeGreaterThan(6);
    expect(holdsAnIban(kept)).toBe(false);
    for (const number of [PAYEE.iban, OPENING.iban, 'AE460090000000123456789'])
      expect(kept).not.toContain(number.slice(-8));
  });

  it('says nothing of an IBAN when Spare is unavailable', async () => {
    const { rail, stub } = spareOnStub(setUp());
    stub.failNext({ status: 503, code: 'unavailable' }, '/verifications');

    const failure = await rail
      .registerBeneficiary({ route: 'pass_through', organizationId: ORG, registrationId: 'reg-1', payee: PAYEE })
      .catch((error: unknown) => error);

    expect(failure).toBeInstanceOf(RailUnavailable);
    expect((failure as Error).message).not.toContain(PAYEE.iban);
    expect(JSON.stringify(failure)).not.toContain(PAYEE.iban);
  });
});
