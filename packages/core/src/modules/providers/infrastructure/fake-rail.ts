// The fake payment partner (ADR-004 §8: every adapter has a fake), shaped on
// the UAE Open Finance rail (rail map §2, §3): a link is a payment consent the
// business approves at its bank, with the bank's controls and an expiry; a
// renewal is a new consent linked to the old (`BaseConsentId`); a consent may
// be suspended and come back, or end revoked, expired or consumed. Its bank
// offers the sandbox's synthetic business accounts, and its answers pass the
// same account-number check a real adapter's must. Its payees are in
// fake-payees.ts, its payments in fake-payments.ts (Phase 4 B2).
//
// `bank` plays everything that happens outside Agent X: the business at its
// bank, a person at the partner's payee form, the partner changing a consent,
// the partner going down or its answer being lost. Tests use it, and the
// Phase 1 demo on staging stands in for the partner with it.
//
// It keeps its records where `records` says (D2-1): in memory for the unit
// tests, in the database on staging, so a link or payee outlives a restart
// and the API and the bank's steps see the same partner. Everything the
// partner holds is one organisation's, so every call and every bank step
// names the organisation it acts for. The partner going down or losing an
// answer (`goDown`, `loseNextAnswer`) is not a record: it holds only for the
// fake it is set on, in that process, as the unit tests use it.
import { type Clock, DAY_MS, type IdGenerator } from '../../../shared-kernel/index.ts';
import { accountHint, withoutAccountNumbers } from '../domain/account-numbers.ts';
import {
  BENEFICIARY_ROUTES,
  type BeneficiaryRoute,
  type ConsentControls,
  type ConsentPayees,
  ConsentRenewalRefused,
  type FinancialRailAdapter,
  type FundingSourceState,
  type LinkContext,
  type LinkOutcome,
  type PartnerLinkSession,
  type PayeeDetails,
  RailUnavailable,
  type RenewalContext,
  type SourceLookup,
  type SourceSummary,
} from '../domain/rail.ts';
import { PARTNER_IDEMPOTENCY_KEY } from '../domain/payments.ts';
import { availabilityOf, type ConsentStatus, consentMayMove } from '../domain/uae-consent.ts';
import { uaeBlockOf } from '../domain/uae-reject-codes.ts';
import {
  type FakeMessage,
  signFakeBody,
  signFakeMessage,
  type SignedMessage,
  verifyFakeMessage,
} from './fake-events.ts';
import { createFakePayments } from './fake-payments.ts';
import { createFakePayees, FakeBankRefused, FORM_ORIGIN } from './fake-payees.ts';
import {
  createMemoryRecords,
  type FakePartnerStore,
  type FakeRecord,
  type FakeRecords,
  type SourceBody,
} from './fake-records.ts';
import { type RailAccount, SANDBOX_ACCOUNTS } from './sandbox-accounts.ts';

/** The rail's idempotency key, which our link and registration IDs are: at most 40 characters, no spaces (rail map §3, `x-idempotency-key`). */
const PARTNER_KEY = /^[^\s]{1,40}$/;
const MINUTE_MS = 60_000;
/** The fake partner's pages: its own origin, which every `authoriseUrl` it gives is on. */
const AUTHORISE_ORIGIN = 'https://bank.fake-partner.invalid';
const AUTHORISE_BASE = `${AUTHORISE_ORIGIN}/authorise/`;
/**
 * The most payees a renewal of an open consent may name: the standard's
 * variable consent's 10. A listed consent's renewal keeps its own limit.
 */
const RENEWAL_LIMIT = 10;

/** The controls a business approves unless a test says otherwise: AED 50,000 a payment, AED 200,000 and 100 payments a month. */
export const USUAL_CONTROLS = {
  currency: 'AED',
  period: 'month',
  maxPaymentMinor: 5_000_000n,
  maxPeriodMinor: 20_000_000n,
  maxPeriodPayments: 100,
} satisfies ConsentControls;

export interface FakeRailOptions {
  readonly clock: Clock;
  readonly ids: IdGenerator;
  /** Where the partner keeps its records: in memory unless given (the database's on staging). */
  readonly records?: FakePartnerStore;
  readonly accounts?: readonly RailAccount[];
  /** How long a person has to approve a link at their bank. */
  readonly linkMinutes?: number;
  /** How long an approved consent lasts. */
  readonly consentDays?: number;
  /** How a supplier's details may reach this partner: both, unless a test mirrors a partner with one. */
  readonly beneficiaryRoutes?: readonly BeneficiaryRoute[];
  /** Whether this partner gives the same payee identity for the same account (BEN-2). */
  readonly stablePayeeIdentity?: boolean;
  /** How long a person has to fill in the hosted payee form. */
  readonly formMinutes?: number;
}

export interface ApproveOptions {
  readonly controls?: ConsentControls;
  /** Whom the consent lets the business pay (5B): any, unless a test lists them as a bank with a limit would. */
  readonly payees?: ConsentPayees;
  /** The business's bank needs another authoriser (rail map §2 step 3): the consent waits for them. */
  readonly awaitingOtherAuthorisers?: boolean;
}

/** An account the fake bank offers, as a business picks it there: its ID at the bank and the safe summary alone. */
export interface FakeBankAccount {
  readonly accountId: string;
  readonly summary: SourceSummary;
}

export { type FakeBankRefusal, FakeBankRefused } from './fake-payees.ts';

/** What happens outside Agent X, at the business's bank and the partner, each for the organisation named. */
export interface FakeBank {
  /** The accounts the bank offers a business approving a link. */
  accounts(): readonly FakeBankAccount[];
  /** The business approves the link at its bank with one of its accounts; gives the consent's ID. */
  approve(organizationId: string, sessionRef: string, accountId: string, options?: ApproveOptions): Promise<string>;
  /** The business turns the link, or a renewal, down at its bank: a renewal's old consent stands. */
  reject(organizationId: string, sessionRef: string): Promise<void>;
  /**
   * The business approves a renewal at its bank (5B3b): a new consent naming
   * the renewal's payees, within the old one's limit, made first; only then
   * the old one gone, so the source is never without a consent. Gives its ID.
   */
  approveRenewal(organizationId: string, sessionRef: string): Promise<string>;
  /** The partner or the bank moves a source's current consent, as the rail allows. */
  changeConsent(organizationId: string, consentId: string, to: ConsentStatus): Promise<void>;
  /** The business renews: a new consent, linked to the old one, for the same source, the old one's terms unless named; gives its ID. */
  renew(
    organizationId: string,
    externalRef: string,
    controls?: ConsentControls,
    payees?: ConsentPayees,
  ): Promise<string>;
  /** A person fills in the partner's hosted payee form, opened at `formUrl`; the form refuses details it can't take. */
  fillForm(organizationId: string, formUrl: string, payee: PayeeDetails): Promise<void>;
  /** Every call to this fake fails, as if the partner didn't answer, until it comes back: this process's fake alone. */
  goDown(): void;
  comeBack(): void;
  /** The next call to this fake is done at the partner, but its answer is lost: the caller sees RailUnavailable. */
  loseNextAnswer(): void;
  /** The partner sends a message (fake-events.ts): its body and headers, signed with the fake's own key now. */
  signEvent(message: FakeMessage): Promise<SignedMessage>;
  /** Any body, signed with the fake's own key now: a test's own shapes, malformed ones among them. */
  signBody(body: Buffer): Promise<SignedMessage>;
}

export interface FakeRail extends FinancialRailAdapter {
  readonly bank: FakeBank;
}

const ACCOUNT_TYPES = { Retail: 'retail', SME: 'sme', Corporate: 'corporate' } as const;

/** A consent open to any payee: the fake's, unless a test lists them. */
const OPEN: ConsentPayees = { kind: 'open' };

/** A listed consent's payees, as the bank holds them: no more than its limit, as a bank refuses more (5B); only tests list them. */
const listedWithin = (payees: ConsentPayees): ConsentPayees => {
  if (payees.kind === 'listed' && !(Number.isSafeInteger(payees.limit) && payees.limit >= 1)) {
    throw new RangeError('A listed consent takes at least one payee');
  }
  if (payees.kind === 'listed' && payees.beneficiaryRefs.length > payees.limit) {
    throw new RangeError(`The bank takes at most ${String(payees.limit)} payees in a consent`);
  }
  return payees;
};

/** The account's IBAN: the sandbox's accounts all have one, and a summary hints at nothing else. */
function ibanOf(account: RailAccount): string {
  const iban = account.AccountIdentifiers.find((identifier) => identifier.SchemeName === 'IBAN');
  if (iban === undefined) throw new Error('The fake bank offers only accounts with an IBAN');
  return iban.Identification;
}

function summaryOf(account: RailAccount): SourceSummary {
  return {
    holderName: account.AccountHolderName,
    accountType: ACCOUNT_TYPES[account.AccountType],
    currency: account.Currency,
    hint: accountHint(ibanOf(account)),
  };
}

const controlsOf = ({ maxPaymentMinor, maxPeriodMinor, ...rest }: SourceBody['controls']): ConsentControls => ({
  ...rest,
  maxPaymentMinor: maxPaymentMinor === null ? null : BigInt(maxPaymentMinor),
  maxPeriodMinor: maxPeriodMinor === null ? null : BigInt(maxPeriodMinor),
});

const controlsBody = ({ maxPaymentMinor, maxPeriodMinor, ...rest }: ConsentControls): SourceBody['controls'] => ({
  ...rest,
  maxPaymentMinor: maxPaymentMinor?.toString() ?? null,
  maxPeriodMinor: maxPeriodMinor?.toString() ?? null,
});

export function createFakeRail(options: FakeRailOptions): FakeRail {
  const {
    clock,
    ids,
    records = createMemoryRecords(),
    accounts = SANDBOX_ACCOUNTS,
    linkMinutes = 15,
    consentDays = 365,
    beneficiaryRoutes = BENEFICIARY_ROUTES,
    stablePayeeIdentity = true,
    formMinutes = 30,
  } = options;
  const payees = createFakePayees({
    clock,
    ids,
    accounts,
    routes: beneficiaryRoutes,
    stablePayeeIdentity,
    formMinutes,
  });
  const payments = createFakePayments({ clock });
  let down = false;
  let loseAnswer = false;
  // Read once a process: it never changes (0063). One that fails to read is asked for again next time.
  let key: Promise<Buffer> | undefined;
  const eventKey = (): Promise<Buffer> => {
    key ??= records.eventKey().catch((error: unknown) => {
      key = undefined;
      throw error;
    });
    return key;
  };

  const accountOf = (accountId: string): RailAccount => {
    const account = accounts.find((each) => each.AccountId === accountId);
    if (account === undefined) throw new Error('The bank has no such account');
    return account;
  };

  const notWaiting = () => new FakeBankRefused('no_link_waiting', 'No link waiting at the bank under that session');

  /** The session waiting at the bank, a link's or a renewal's (5B3b). */
  const openSession = async (held: FakeRecords, sessionRef: string): Promise<FakeRecord<'link'>> => {
    const session = await held.byAlias('link', sessionRef);
    if (session?.body.outcome !== 'open' || clock.now() >= new Date(session.body.expiresAt)) throw notWaiting();
    return session;
  };

  /** A consent past its expiry is expired, when it was still pending or in use (the rail's lifecycle). */
  const brought = (body: SourceBody): SourceBody =>
    clock.now() >= new Date(body.expiresAt) && consentMayMove(body.status, 'Expired')
      ? { ...body, status: 'Expired', statusChangedAt: body.expiresAt }
      : body;

  const stateOf = (organizationId: string, source: FakeRecord<'source'>): FundingSourceState => {
    const body = brought(source.body);
    const account = accountOf(body.accountId);
    return withoutAccountNumbers(
      {
        organizationId,
        externalRef: source.ref,
        accountConsentId: source.alias,
        replacesConsentId: body.replacesConsentId,
        availability: availabilityOf(body.status),
        consentStatus: body.status,
        statusChangedAt: new Date(body.statusChangedAt),
        consentExpiresAt: new Date(body.expiresAt),
        controls: controlsOf(body.controls),
        payees: body.payees ?? OPEN,
        summary: summaryOf(account),
      },
      account.AccountIdentifiers.map((identifier) => identifier.Identification),
    );
  };

  /** A new consent for a source, from now: its ID and its body. */
  const newConsent = (
    accountId: string,
    replacesConsentId: string | null,
    controls: ConsentControls,
    payees: ConsentPayees,
    status: ConsentStatus,
  ): { consentId: string; body: SourceBody } => {
    const now = clock.now();
    return {
      consentId: `fake-consent-${ids.next()}`,
      body: {
        accountId,
        replacesConsentId,
        status,
        statusChangedAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + consentDays * DAY_MS).toISOString(),
        controls: controlsBody(controls),
        payees: listedWithin(payees),
      },
    };
  };

  /**
   * The source's consent renewed: the new one made, then put in the old one's
   * place, after which the old one is no more (a payment under it is refused).
   */
  const renewed = async (
    held: FakeRecords,
    externalRef: string,
    controls: ConsentControls | undefined,
    payees: ConsentPayees | undefined,
  ): Promise<string> => {
    const old = await held.get('source', externalRef);
    if (old === undefined) throw new Error('No such source');
    const next = newConsent(
      old.body.accountId,
      old.alias,
      controls ?? controlsOf(old.body.controls),
      payees ?? old.body.payees ?? OPEN,
      'Authorized',
    );
    await held.update('source', { ref: externalRef, alias: next.consentId, body: next.body });
    return next.consentId;
  };

  /** The most payees a renewal of the source may name: its consent's own limit, or RENEWAL_LIMIT for an open one. */
  const renewalLimit = async (held: FakeRecords, externalRef: string): Promise<number> => {
    const payees = (await held.get('source', externalRef))?.body.payees;
    return payees?.kind === 'listed' ? payees.limit : RENEWAL_LIMIT;
  };

  /** Why a renewal can't start, or undefined: a source and payees of the organisation's own, within the limit. */
  const renewalRefusal = async (
    held: FakeRecords,
    { externalRef, payeeRefs }: RenewalContext,
  ): Promise<ConsentRenewalRefused | undefined> => {
    if ((await held.get('source', externalRef)) === undefined) return new ConsentRenewalRefused('source_unknown');
    for (const ref of payeeRefs) {
      if (!(await payees.isPayee(held, ref))) return new ConsentRenewalRefused('payee_unknown');
    }
    const limit = await renewalLimit(held, externalRef);
    return payeeRefs.length > limit ? new ConsentRenewalRefused('over_limit') : undefined;
  };

  const bank: FakeBank = {
    accounts: () => accounts.map((account) => ({ accountId: account.AccountId, summary: summaryOf(account) })),
    approve: (organizationId, sessionRef, accountId, approval = {}) =>
      records.within(organizationId, async (held) => {
        const account = accounts.find((each) => each.AccountId === accountId);
        if (account === undefined) throw new FakeBankRefused('no_such_account', 'The bank has no such account');
        // The usual limits, in the account's own currency (the S68 audit), unless a test names others.
        const {
          controls = { ...USUAL_CONTROLS, currency: account.Currency },
          payees = OPEN,
          awaitingOtherAuthorisers = false,
        } = approval;
        const session = await openSession(held, sessionRef);
        // A renewal's session makes no new source: it is approved as a renewal.
        if (session.body.renewal !== undefined) throw notWaiting();
        const externalRef = `fake-source-${ids.next()}`;
        const { consentId, body } = newConsent(
          accountId,
          null,
          controls,
          payees,
          awaitingOtherAuthorisers ? 'AwaitingAuthorization' : 'Authorized',
        );
        await held.add('source', { ref: externalRef, alias: consentId, body });
        await held.update('link', { ...session, body: { ...session.body, outcome: { externalRef } } });
        return consentId;
      }),
    reject: (organizationId, sessionRef) =>
      records.within(organizationId, async (held) => {
        const session = await openSession(held, sessionRef);
        await held.update('link', { ...session, body: { ...session.body, outcome: 'rejected' } });
      }),
    approveRenewal: (organizationId, sessionRef) =>
      records.within(organizationId, async (held) => {
        const session = await openSession(held, sessionRef);
        if (session.body.renewal === undefined) throw notWaiting();
        const { externalRef, payeeRefs } = session.body.renewal;
        const limit = await renewalLimit(held, externalRef);
        const consentId = await renewed(held, externalRef, undefined, {
          kind: 'listed',
          limit,
          beneficiaryRefs: payeeRefs,
        });
        await held.update('link', { ...session, body: { ...session.body, outcome: { externalRef } } });
        return consentId;
      }),
    changeConsent: (organizationId, consentId, to) =>
      records.within(organizationId, async (held) => {
        const source = await held.byAlias('source', consentId);
        if (source === undefined) throw new Error('No source holds that consent now');
        const body = brought(source.body);
        if (!consentMayMove(body.status, to))
          throw new Error(`The rail doesn't move a consent from ${body.status} to ${to}`);
        await held.update('source', {
          ...source,
          body: { ...body, status: to, statusChangedAt: clock.now().toISOString() },
        });
      }),
    renew: (organizationId, externalRef, controls, payees) =>
      records.within(organizationId, (held) => renewed(held, externalRef, controls, payees)),
    fillForm: (organizationId, formUrl, payee) =>
      records.within(organizationId, (held) => payees.fillForm(held, formUrl, payee)),
    goDown() {
      down = true;
    },
    comeBack() {
      down = false;
    },
    signEvent: async (message) => signFakeMessage(await eventKey(), message, clock.now()),
    signBody: async (body) => signFakeBody(await eventKey(), body, clock.now()),
    loseNextAnswer() {
      loseAnswer = true;
    },
  };

  /**
   * Every call answers later, as a partner's would. While the partner is down
   * it fails, having done nothing; a lost answer fails after the work is done.
   */
  const answer = async <T>(work: () => Promise<T>): Promise<T> => {
    await Promise.resolve();
    if (down) throw new RailUnavailable();
    const answered = await work();
    if (loseAnswer) {
      loseAnswer = false;
      throw new RailUnavailable();
    }
    return answered;
  };

  const partnerKey = (id: string): void => {
    if (!PARTNER_KEY.test(id)) throw new RangeError('A link or registration ID is 1 to 40 characters, with no spaces');
  };

  const sessionOf = (session: FakeRecord<'link'>): PartnerLinkSession => ({
    linkId: session.ref,
    sessionRef: session.alias,
    authoriseUrl: `${AUTHORISE_BASE}${session.alias}`,
    expiresAt: new Date(session.body.expiresAt),
  });

  const outcomeOf = async (held: FakeRecords, session: FakeRecord<'link'> | undefined): Promise<LinkOutcome> => {
    if (session === undefined) return { kind: 'refused', reason: 'unknown' };
    const { outcome, expiresAt } = session.body;
    if (outcome === 'rejected') return { kind: 'refused', reason: 'rejected' };
    if (outcome === 'open')
      return clock.now() >= new Date(expiresAt) ? { kind: 'refused', reason: 'expired' } : { kind: 'waiting' };
    const source = await held.get('source', outcome.externalRef);
    if (source === undefined) throw new Error('A linked session names a source the partner lost');
    return { kind: 'linked', source: stateOf(held.organizationId, source) };
  };

  return {
    bank,

    // The fake's own: no regulated entity stands behind it, which its names say.
    identity: { partner: 'fake', legalEntityId: 'FAKE-NOT-REGULATED', licenceRef: 'FAKE-NO-LICENCE' },

    authoriseOrigin: AUTHORISE_ORIGIN,

    formOrigin: FORM_ORIGIN,

    capabilities: () =>
      answer(() =>
        Promise.resolve({
          idempotentSubmission: true,
          beneficiaryRoutes: [...beneficiaryRoutes],
          stablePayeeIdentity,
          consentRenewal: true,
        }),
      ),

    startSourceLink: ({ organizationId, linkId }: LinkContext): Promise<PartnerLinkSession> =>
      answer(() => {
        partnerKey(linkId);
        return records.within(organizationId, async (held) => {
          const session: FakeRecord<'link'> = {
            ref: linkId,
            alias: `fake-link-${ids.next()}`,
            body: {
              expiresAt: new Date(clock.now().getTime() + linkMinutes * MINUTE_MS).toISOString(),
              outcome: 'open',
            },
          };
          // Adds nothing when a call with the same ID started it, earlier or
          // at once: its session, read back, is the session.
          await held.add('link', session);
          return sessionOf((await held.get('link', linkId)) ?? session);
        });
      }),

    startConsentRenewal: (renewal: RenewalContext): Promise<PartnerLinkSession> =>
      answer(() => {
        partnerKey(renewal.linkId);
        return records.within(renewal.organizationId, async (held) => {
          // The same ID again answers its session, whatever comes with it, as a link's start does.
          const known = await held.get('link', renewal.linkId);
          if (known !== undefined) return sessionOf(known);
          const refused = await renewalRefusal(held, renewal);
          if (refused !== undefined) throw refused;
          const session: FakeRecord<'link'> = {
            ref: renewal.linkId,
            alias: `fake-renewal-${ids.next()}`,
            body: {
              expiresAt: new Date(clock.now().getTime() + linkMinutes * MINUTE_MS).toISOString(),
              outcome: 'open',
              renewal: { externalRef: renewal.externalRef, payeeRefs: [...renewal.payeeRefs] },
            },
          };
          // Adds nothing when a call with the same ID started it at once: its session, read back, is the session.
          await held.add('link', session);
          return sessionOf((await held.get('link', renewal.linkId)) ?? session);
        });
      }),

    confirmSourceLink: ({ organizationId, linkId }: LinkContext): Promise<LinkOutcome> =>
      answer(() => records.within(organizationId, async (held) => outcomeOf(held, await held.get('link', linkId)))),

    getSourceState: ({ organizationId, externalRef }): Promise<SourceLookup> =>
      answer(() =>
        records.within(organizationId, async (held): Promise<SourceLookup> => {
          const source = await held.get('source', externalRef);
          return source === undefined
            ? { kind: 'not_found' }
            : { kind: 'found', source: stateOf(organizationId, source) };
        }),
      ),

    registerBeneficiary: (input) =>
      answer(() => {
        partnerKey(input.registrationId);
        return records.within(input.organizationId, (held) => payees.register(held, input));
      }),

    getBeneficiaryState: (ref) => answer(() => records.within(ref.organizationId, (held) => payees.stateOf(held, ref))),

    // A payment whose script loses its answer (decision 5's `.02` and `.03`) was made at the partner first: its
    // record is committed, then the caller sees what a timeout or a 409 gives it, an outcome it can't know.
    submitApprovedIntent: (intent) =>
      answer(async () => {
        if (!PARTNER_IDEMPOTENCY_KEY.test(intent.instructionId)) {
          throw new RangeError('An instruction ID is 1 to 40 characters, with no spaces');
        }
        const { result, lost } = await records.within(intent.organizationId, (held) => payments.submit(held, intent));
        if (lost) throw new RailUnavailable();
        return result;
      }),

    getExecution: (ref) => answer(() => records.within(ref.organizationId, (held) => payments.lookup(held, ref))),

    // Checked here, not at the partner: no call to make, so never down.
    verifyEvent: async (body, headers) => verifyFakeMessage(await eventKey(), body, headers, clock.now()),
    // The fake's codes are the standard's (`AANI.`, `Consent.`): its map.
    blockOf: uaeBlockOf,
  };
}
