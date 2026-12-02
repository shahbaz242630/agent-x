// The rail adapter contract (Phase 4 B2's promise, gate H6): what Agent X
// relies on from any partner, asked through the port alone, so the fake now
// and a real partner's adapter later (Phase 5, its sandbox) pass the same
// tests. Each adapter's own test file calls `railContract` with how to set it
// up; what only a fake can do (choose an outcome, lose an answer) stays in
// that adapter's own tests.
//
// - An intent accepted is answered about that intent alone; where the partner
//   says it takes an idempotency key, the same instruction ID again answers as
//   the first, one payment; a refusal carries its reject code, the proof
//   nothing was made (ADR-007 §9, §11).
// - The state an answer gives is the adapter's own reading of its partner's
//   status, held to the four rail-neutral ones (partner S225: each partner's
//   words stay in its adapter).
// - The lookup by our instruction ID finds an accepted payment, whether the
//   partner takes a key or not, only for its own organisation; one never
//   given is not found, which proves nothing.
// - A payee registered again under the same ID answers as the first (BEN-6).
// - A message is verified over its raw body, or refused, never thrown for.
// - A renewal (5B3b), where the partner offers one: a session on its own
//   pages, the same again for the same ID, waiting until the bank approves,
//   then the same source on a new consent naming the old one and the payees
//   asked; a payee it holds none of refused at the start. Where it doesn't, it
//   refuses cleanly (`not_offered`), starting nothing.
import { describe, expect, it } from 'vitest';

import { keptWordState } from './domain/kept-status-words.ts';
import { type ApprovedPaymentIntent, paymentStateOf } from './domain/payments.ts';
import type { EventHeaders } from './domain/events.ts';
import {
  ConsentRenewalRefused,
  type FinancialRailAdapter,
  isPartnerPage,
  type PartnerLinkSession,
  type PayeeDetails,
} from './domain/rail.ts';

/** An adapter set up for the contract: an organisation with a consent and a payee it can pay. */
export interface RailUnderContract {
  readonly rail: FinancialRailAdapter;
  readonly organizationId: string;
  /** Another organisation of the partner's, holding none of the first's payments. */
  readonly otherOrganizationId: string;
  /** The organisation's consent a payment may be made under. */
  readonly accountConsentId: string;
  /** The partner's reference for the source that consent is on. */
  readonly externalRef: string;
  /** The partner's reference of a payee registered for the organisation. */
  readonly beneficiaryRef: string;
  /** Amounts in minor units the partner answers as named: one it accepts, one it refuses. */
  readonly amounts: { readonly accepted: bigint; readonly refused: bigint };
  /** A payee's details a pass-through registration may carry. */
  readonly payee: PayeeDetails;
  /** A new UUID: our instruction and registration IDs. */
  readonly newId: () => string;
  /** A message the partner signed now, naming the consent; left out where a test can't make one. */
  readonly signedMessage?: () => Promise<{ readonly body: Uint8Array; readonly headers: EventHeaders }>;
  /** The business approving a renewal at its bank; left out where a test can't play it. */
  readonly approveRenewal?: (session: PartnerLinkSession) => Promise<void>;
}

/** The contract's tests, for the adapter `setUp` makes afresh for each. */
export function railContract(name: string, setUp: () => Promise<RailUnderContract>): void {
  /** An intent of `amount` under the organisation's consent, to its payee, by a new instruction ID. */
  const intentOf = (under: RailUnderContract, amountMinor: bigint): ApprovedPaymentIntent => ({
    organizationId: under.organizationId,
    instructionId: under.newId(),
    accountConsentId: under.accountConsentId,
    beneficiaryRef: under.beneficiaryRef,
    amountMinor,
    currency: 'AED',
    paymentReference: 'INV-CONTRACT-1',
    // v2.2 carries the payer's trade licence on each payment (5B3c): every adapter takes an intent with one.
    payerTradeLicence: 'CN-1234567',
  });

  describe(`the rail adapter contract: ${name} (B2, gate H6)`, () => {
    it('says what it can do: its payment key, its payee routes and whether its payee identity is stable', async () => {
      const { rail } = await setUp();
      const can = await rail.capabilities();

      expect(typeof can.idempotentSubmission).toBe('boolean');
      expect(can.beneficiaryRoutes.length).toBeGreaterThan(0);
      for (const route of can.beneficiaryRoutes) expect(['hosted', 'pass_through']).toContain(route);
      expect(typeof can.stablePayeeIdentity).toBe('boolean');
      expect(typeof can.consentRenewal).toBe('boolean');
    });

    /** A renewal of the organisation's source naming `payeeRefs`, under a new ID. */
    const renewalOf = (under: RailUnderContract, payeeRefs: readonly string[]) => ({
      organizationId: under.organizationId,
      linkId: under.newId(),
      externalRef: under.externalRef,
      payeeRefs,
    });

    it('starts a renewal on its own pages where it offers one, the same again for the same ID, and waits for the bank', async () => {
      const under = await setUp();
      const renewal = renewalOf(under, [under.beneficiaryRef]);
      if (!(await under.rail.capabilities()).consentRenewal) {
        await expect(under.rail.startConsentRenewal(renewal)).rejects.toEqual(new ConsentRenewalRefused('not_offered'));
        return;
      }

      const session = await under.rail.startConsentRenewal(renewal);

      expect(session.linkId).toBe(renewal.linkId);
      expect(isPartnerPage(session.authoriseUrl, under.rail.authoriseOrigin)).toBe(true);
      expect(await under.rail.startConsentRenewal(renewal)).toEqual(session);
      expect(await under.rail.confirmSourceLink(renewal)).toEqual({ kind: 'waiting' });
    });

    it('moves the same source to a new consent naming the old one and the payees asked, once approved', async (context) => {
      const under = await setUp();
      if (!(await under.rail.capabilities()).consentRenewal || under.approveRenewal === undefined) {
        context.skip();
        return;
      }
      const renewal = renewalOf(under, [under.beneficiaryRef]);

      await under.approveRenewal(await under.rail.startConsentRenewal(renewal));
      const outcome = await under.rail.confirmSourceLink(renewal);

      if (outcome.kind !== 'linked') throw new Error(`not linked: ${outcome.kind}`);
      expect(outcome.source).toMatchObject({
        organizationId: under.organizationId,
        externalRef: under.externalRef,
        replacesConsentId: under.accountConsentId,
        payees: { kind: 'listed', beneficiaryRefs: [under.beneficiaryRef] },
      });
      expect(outcome.source.accountConsentId).not.toBe(under.accountConsentId);
    });

    it('refuses a renewal naming a payee it holds none of for the organisation, starting nothing', async (context) => {
      const under = await setUp();
      if (!(await under.rail.capabilities()).consentRenewal) {
        context.skip();
        return;
      }
      const renewal = renewalOf(under, [under.beneficiaryRef, 'no-such-payee']);

      await expect(under.rail.startConsentRenewal(renewal)).rejects.toEqual(new ConsentRenewalRefused('payee_unknown'));
      expect(await under.rail.confirmSourceLink(renewal)).toEqual({ kind: 'refused', reason: 'unknown' });
    });

    it('accepts an intent and answers about that intent alone', async () => {
      const under = await setUp();
      const intent = intentOf(under, under.amounts.accepted);

      const answer = await under.rail.submitApprovedIntent(intent);

      if (answer.kind !== 'accepted') throw new Error(`not accepted: ${answer.kind}`);
      expect(answer.execution).toMatchObject({
        organizationId: intent.organizationId,
        instructionId: intent.instructionId,
        amountMinor: intent.amountMinor,
        currency: intent.currency,
      });
      expect(answer.execution.paymentInstructionRef).not.toBe('');
      expect(answer.execution.providerStatus).not.toBe('');
      expect(['PROCESSING', 'SUCCEEDED', 'FAILED', 'UNKNOWN']).toContain(answer.execution.state);
      expect(['PROCESSING', 'SUCCEEDED', 'FAILED', 'UNKNOWN']).toContain(paymentStateOf(answer.execution));
      // Its word is one the kept words know, so the exception list reads it later (kept-status-words.ts);
      // with no rail and no proof named, the two readings agree.
      expect(keptWordState(answer.execution.providerStatus)).toBeDefined();
      if (answer.execution.rail === null && !answer.execution.noDebitProven) {
        expect(keptWordState(answer.execution.providerStatus)).toBe(paymentStateOf(answer.execution));
      }
    });

    it('answers the same instruction ID again as the first, where it takes a key: one payment, found by it', async (context) => {
      const under = await setUp();
      // A partner with no key is never sent the same intent twice (ADR-007 §10); slice 5D holds it to its own rule.
      if (!(await under.rail.capabilities()).idempotentSubmission) {
        context.skip();
        return;
      }
      const intent = intentOf(under, under.amounts.accepted);

      const first = await under.rail.submitApprovedIntent(intent);
      const again = await under.rail.submitApprovedIntent(intent);
      const found = await under.rail.getExecution({
        organizationId: intent.organizationId,
        instructionId: intent.instructionId,
      });

      if (first.kind !== 'accepted' || again.kind !== 'accepted') throw new Error('not accepted twice');
      expect(again.execution.paymentInstructionRef).toBe(first.execution.paymentInstructionRef);
      if (found.kind !== 'found') throw new Error('not found by its key');
      expect(found.execution).toMatchObject({
        instructionId: intent.instructionId,
        paymentInstructionRef: first.execution.paymentInstructionRef,
        amountMinor: intent.amountMinor,
      });
    });

    it('finds an accepted intent afterwards by its instruction ID, key or none', async () => {
      const under = await setUp();
      const intent = intentOf(under, under.amounts.accepted);

      const answer = await under.rail.submitApprovedIntent(intent);
      const found = await under.rail.getExecution({
        organizationId: intent.organizationId,
        instructionId: intent.instructionId,
      });

      if (answer.kind !== 'accepted') throw new Error(`not accepted: ${answer.kind}`);
      if (found.kind !== 'found') throw new Error('an accepted intent not found by its instruction ID');
      expect(found.execution).toMatchObject({
        instructionId: intent.instructionId,
        paymentInstructionRef: answer.execution.paymentInstructionRef,
      });
    });

    // LP11: two admins marked a payment paid naming the partner's payment; the bank check asks by that one too.
    it('finds an accepted intent by the partner’s reference it gave, and answers ref_mismatch for another', async () => {
      const under = await setUp();
      const intent = intentOf(under, under.amounts.accepted);
      const answer = await under.rail.submitApprovedIntent(intent);
      if (answer.kind !== 'accepted') throw new Error(`not accepted: ${answer.kind}`);
      const { organizationId, instructionId } = intent;

      const named = await under.rail.getExecution({
        organizationId,
        instructionId,
        partnerRef: answer.execution.paymentInstructionRef,
      });
      const other = await under.rail.getExecution({ organizationId, instructionId, partnerRef: 'not-this-payment-1' });

      expect(named).toMatchObject({ kind: 'found', execution: { instructionId } });
      expect(other).toEqual({ kind: 'ref_mismatch' });
    });

    it('refuses with a reject code, its proof nothing was made', async () => {
      const under = await setUp();

      const answer = await under.rail.submitApprovedIntent(intentOf(under, under.amounts.refused));

      if (answer.kind !== 'refused') throw new Error(`not refused: ${answer.kind}`);
      expect(answer.code).not.toBe('');
    });

    it('finds nothing for an instruction it was never given, and nothing of one organisation’s for another', async () => {
      const under = await setUp();
      const intent = intentOf(under, under.amounts.accepted);
      await under.rail.submitApprovedIntent(intent);

      expect(
        await under.rail.getExecution({ organizationId: under.organizationId, instructionId: under.newId() }),
      ).toEqual({ kind: 'not_found' });
      expect(
        await under.rail.getExecution({
          organizationId: under.otherOrganizationId,
          instructionId: intent.instructionId,
        }),
      ).toEqual({ kind: 'not_found' });
    });

    it('answers a payee registered again under the same ID as the first, whatever details come with it', async () => {
      const under = await setUp();
      const { beneficiaryRoutes } = await under.rail.capabilities();
      const registrationId = under.newId();
      const registration = beneficiaryRoutes.includes('pass_through')
        ? ({ route: 'pass_through', organizationId: under.organizationId, registrationId, payee: under.payee } as const)
        : ({ route: 'hosted', organizationId: under.organizationId, registrationId } as const);

      const first = await under.rail.registerBeneficiary(registration);
      const again = await under.rail.registerBeneficiary(
        registration.route === 'pass_through'
          ? { ...registration, payee: { ...under.payee, name: `${under.payee.name} Again` } }
          : registration,
      );

      expect(again).toEqual(first);
      expect(await under.rail.getBeneficiaryState({ organizationId: under.organizationId, registrationId })).toEqual(
        first,
      );
      // Another organisation's registration under the same ID answers as none.
      expect(
        await under.rail.getBeneficiaryState({ organizationId: under.otherOrganizationId, registrationId }),
      ).toEqual({ kind: 'refused', reason: 'unknown' });
    });

    it('refuses a message it can’t verify, never throwing, whatever it holds', async () => {
      const { rail } = await setUp();
      const bodies = [Buffer.from(''), Buffer.from('not json'), Buffer.from('{"Meta":{}}'), Buffer.from([0xff, 0x00])];
      const headers: EventHeaders[] = [{}, { 'content-type': 'application/json', 'x-signature': 'v1=0' }];

      for (const body of bodies) {
        for (const each of headers) expect((await rail.verifyEvent(body, each)).kind).toBe('refused');
      }
    });

    it('verifies a message the partner signed, naming the consent, with a key to tell a replay', async (context) => {
      const under = await setUp();
      if (under.signedMessage === undefined) {
        context.skip();
        return;
      }
      const { body, headers } = await under.signedMessage();

      const check = await under.rail.verifyEvent(body, headers);

      if (check.kind !== 'verified') throw new Error(`refused: ${check.reason}`);
      expect(check.event.partner).toBe(under.rail.identity.partner);
      expect(check.event.dedupeKey).not.toBe('');
      expect(check.event.reference).toEqual({ kind: 'consent', consentId: under.accountConsentId });
      expect(await under.rail.verifyEvent(body, headers)).toEqual(check);
      // One byte of the body changed after it was signed: refused, the signature is over the raw body.
      const changed = Buffer.from(body);
      changed[changed.length - 2] = (changed[changed.length - 2] ?? 0) ^ 0x01;
      expect(await under.rail.verifyEvent(changed, headers)).toMatchObject({ kind: 'refused' });
    });
  });
}
