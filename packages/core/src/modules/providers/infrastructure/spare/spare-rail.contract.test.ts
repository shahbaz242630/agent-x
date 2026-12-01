// Spare's adapter held to the rail adapter contract (gate H6; Rule Book §6;
// Phase 5 plan P5-2), on the stub of Spare's published API: the same tests
// the fake passes. Slice 5F runs them again on Spare's sandbox. What only
// Spare's adapter does (its session, its signature, its words, its webhooks)
// is in spare-rail.test.ts and the files beside it.
import { FixedClock, SequentialIds } from '@agentx/testing';

import { railContract } from '../../rail-contract.helper.test.ts';
import { spareUnderTest, TERMS } from './spare-setup.helper.test.ts';

railContract('spare (stub)', async () => {
  const ids = new SequentialIds();
  const { rail, stub, organizationId, otherOrganizationId, payee, linked } = await spareUnderTest({
    clock: new FixedClock(new Date('2026-12-01T08:00:00Z')),
    ids,
  });
  return {
    rail,
    organizationId,
    otherOrganizationId,
    accountConsentId: linked.consentId,
    externalRef: linked.source.externalRef,
    beneficiaryRef: linked.beneficiaryRef,
    // Spare refuses a debit past the consent's limit per payment before making it (`failed_precondition`).
    amounts: { accepted: 100_000n, refused: TERMS.maxPaymentMinor + 1n },
    payee,
    newId: () => ids.next(),
    signedMessage: () =>
      Promise.resolve(stub.deliver(stub.webhookClaims({ type: 'consent.authorised', consentId: linked.consentId }))),
  };
});
