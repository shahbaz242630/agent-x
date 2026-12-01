// Spare's adapter set up on the stub (slice 5C), as the contract and the
// adapter's own tests use it: a key pair made now (none is kept in the
// repository), the adapter and the stub sharing the test's clock, and an
// organisation with a payee registered and a consent naming it, approved.
import { generateKeyPairSync } from 'node:crypto';

import type { FixedClock, SequentialIds } from '@agentx/testing';

import type { SpareConsentTerms } from './spare-links.ts';
import { createSpareRail, type SpareRail, type SpareRailOptions } from './spare-rail.ts';
import { createMemorySpareRecords, type SpareRecords } from './spare-records.ts';
import {
  createSpareStub,
  type NameFixture,
  type SpareStub,
  STUB_API,
  STUB_CLIENT,
  STUB_ISSUER,
  STUB_PAGES,
} from './spare-stub.helper.test.ts';

export const ORG = '00000000-0000-7000-8000-00000000aaaa';
export const OTHER_ORG = '00000000-0000-7000-8000-00000000bbbb';

/** Spare's documented example IBAN (its guides' `creditorAccount`), valid check digits: the payee's. */
export const PAYEE = { name: 'Jasmine AI FZ-LLC', iban: 'AE070331234567890123456' };
/** Another valid UAE IBAN of Spare's examples: the opening creditor's. */
export const OPENING = { name: 'Agent X Opening Creditor', iban: 'AE370330000019101801798' };

/** The consent terms the adapter asks for: AED 50,000 a payment, AED 200,000 and 100 payments a month. */
export const TERMS: SpareConsentTerms = {
  currency: 'AED',
  period: 'month',
  maxPaymentMinor: 5_000_000n,
  maxPeriodMinor: 20_000_000n,
  maxPeriodPayments: 100,
  days: 365,
  purpose: 'GDS',
};

/** The name checks the stub answers: the payee's matches, with the bank's masked name. */
export const NAME_CHECKS: Readonly<Record<string, NameFixture>> = {
  [PAYEE.iban]: { result: 'MATCH', beneficiaryName: 'JAS*** AI*** FZ***' },
};

export interface SpareSetUp {
  readonly clock: FixedClock;
  readonly ids: SequentialIds;
  readonly records?: SpareRecords;
  readonly nameChecks?: Readonly<Record<string, NameFixture>>;
  readonly tokenSeconds?: number;
  readonly refreshSeconds?: number;
  readonly options?: Partial<SpareRailOptions>;
}

/** The adapter and its stub, nothing linked yet. */
export function spareOnStub({
  clock,
  ids,
  records = createMemorySpareRecords(),
  nameChecks = NAME_CHECKS,
  tokenSeconds,
  refreshSeconds,
  options = {},
}: SpareSetUp): {
  readonly rail: SpareRail;
  readonly stub: SpareStub;
  readonly records: SpareRecords;
} {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  // Stand-ins for the dashboard's credentials, made per test so none sits in the repository.
  const appId = `app-${ids.next()}`;
  const apiCredential = `api-${ids.next()}`;
  const stub = createSpareStub({
    clock,
    requestKey: publicKey,
    appId,
    apiKey: apiCredential,
    nameChecks,
    ...(tokenSeconds !== undefined && { tokenSeconds }),
    ...(refreshSeconds !== undefined && { refreshSeconds }),
  });
  const rail = createSpareRail({
    fetch: stub.fetch,
    clock,
    ids,
    records,
    apiOrigin: STUB_API,
    authoriseOrigin: STUB_PAGES,
    appId,
    apiKey: apiCredential,
    signingKey: privateKey,
    clientId: STUB_CLIENT,
    webhookIssuer: STUB_ISSUER,
    legalEntityId: 'SPARE-STUB-ENTITY',
    licenceRef: 'SPARE-STUB-LICENCE',
    terms: TERMS,
    openingCreditor: OPENING,
    ...options,
  });
  return { rail, stub, records };
}

/** The adapter with an organisation's payee registered and a consent naming it, approved at the bank. */
export async function spareUnderTest(setUp: SpareSetUp) {
  const { rail, stub, records } = spareOnStub(setUp);
  const { ids } = setUp;
  const registered = await rail.registerBeneficiary({
    route: 'pass_through',
    organizationId: ORG,
    registrationId: ids.next(),
    payee: PAYEE,
  });
  if (registered.kind !== 'registered') throw new Error(`the payee not registered: ${registered.kind}`);
  const { beneficiaryRef } = registered.beneficiary;
  const linkId = ids.next();
  const session = await rail.startSourceLinkWith({ organizationId: ORG, linkId }, [{ beneficiaryRef, payee: PAYEE }]);
  stub.bank.approve(session.sessionRef);
  const outcome = await rail.confirmSourceLink({ organizationId: ORG, linkId });
  if (outcome.kind !== 'linked') throw new Error(`the link not made: ${outcome.kind}`);
  return {
    rail,
    stub,
    records,
    organizationId: ORG,
    otherOrganizationId: OTHER_ORG,
    payee: PAYEE,
    linked: { linkId, session, beneficiaryRef, consentId: outcome.source.accountConsentId, source: outcome.source },
  };
}
