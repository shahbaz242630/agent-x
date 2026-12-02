// Spare's adapter (Phase 5 slice 5C; plan P5-1, P5-2; ADR-004 §8; partner
// S225: plug and play): the rail port spoken over Spare's UAE API, so the core
// pays through Spare without knowing its name or words. Everything of Spare's
// stays in this folder: its session and signature (spare-http.ts,
// spare-signing.ts), its links and consents (spare-links.ts), its name check
// (spare-payees.ts), its debits (spare-payments.ts), its webhooks
// (spare-events.ts), its words (spare-status.ts), and what it can't give back
// (spare-records.ts).
//
// What Spare can do, as the core reads it (`capabilities`):
// - no idempotency key on a debit (plan F1): the core never resends, and
//   slice 5D finds an unknown outcome by other means;
// - payees only by pass-through (no hosted form, no register): a payee is the
//   name check plus our own reference (an assumption to confirm with Spare);
// - no stable payee identity: Spare's creditor IDs are per consent;
// - no renewal with a new payee list yet (slice 5B3b, `consentRenewal`
//   false): a new consent must name each payee's account, and Spare's consent
//   read gives back only its first creditor while Agent X never keeps an IBAN
//   (ADR-014 §3). How an existing supplier's account reaches a new Spare
//   consent waits on Spare's answers (Licensed-Partner-Questions CNS-1, CNS-3);
//   until then `startConsentRenewal` refuses cleanly, starting nothing.
//
// Built on Spare's published contract and run against a stub of it (plan
// P5-2) until the sandbox opens; slice 5F wires it into the app with its keys
// from Key Vault and a fixed outbound IP, and proves it on the sandbox.
import type { KeyObject } from 'node:crypto';

import type { Clock, IdGenerator } from '../../../../shared-kernel/index.ts';
import {
  ConsentRenewalRefused,
  type FinancialRailAdapter,
  type LinkContext,
  type PartnerLinkSession,
  type PayeeDetails,
  type SourceSummary,
} from '../../domain/rail.ts';
import { uaeBlockOf } from '../../domain/uae-reject-codes.ts';
import { createSpareEvents, SPARE_PARTNER } from './spare-events.ts';
import { createSpareHttp, type SpareFetch } from './spare-http.ts';
import { createSpareLinks, type SpareConsentTerms, type SparePayee } from './spare-links.ts';
import { createSparePayees } from './spare-payees.ts';
import { createSparePayments } from './spare-payments.ts';
import { createMemorySpareRecords, type SpareRecords } from './spare-records.ts';
import { isP256Key } from './spare-signing.ts';

/** Spare has no hosted payee form: an origin no page is ever on, so no `formUrl` can pass `isPartnerPage`. */
const NO_FORM_ORIGIN = 'https://no-payee-form.spare.invalid';

/** How long a person has at Spare's page and their bank, as far as Agent X waits: Spare's answer gives none. */
const LINK_MINUTES = 30;

/** How long a call to Spare may take before its outcome counts as unknown. */
const CALL_TIMEOUT_MS = 10_000;

export interface SpareRailOptions {
  readonly fetch: SpareFetch;
  readonly clock: Clock;
  readonly ids: IdGenerator;
  /** Where the adapter keeps its own records: in memory unless given (a table from slice 5F). */
  readonly records?: SpareRecords;
  /** Spare's API (`https://api.sandbox.tryspare.ae` in its sandbox). */
  readonly apiOrigin: string;
  /** Spare's hosted pages, where a person approves a link (`https://web.sandbox.tryspare.ae` in its sandbox). */
  readonly authoriseOrigin: string;
  readonly appId: string;
  readonly apiKey: string;
  /** Our EC P-256 private key, whose public half Spare holds: every signed write is signed with it. */
  readonly signingKey: KeyObject;
  /** Our client ID at Spare: each webhook token's audience. */
  readonly clientId: string;
  /** Spare's webhook issuer for this environment. */
  readonly webhookIssuer: string;
  /** The regulated entity and licence Spare's service is under (PRD §6.2): configuration, never the API's. */
  readonly legalEntityId: string;
  readonly licenceRef: string;
  readonly terms: SpareConsentTerms;
  /** The creditor a consent names before the business has any supplier: Spare requires one. */
  readonly openingCreditor: PayeeDetails;
  /** The account type a source shows: Spare doesn't say, and only retail banks are live (research §8). */
  readonly accountType?: SourceSummary['accountType'];
  readonly linkMinutes?: number;
  readonly callTimeoutMs?: number;
}

/** The adapter, and the link that names its payees, which 5B3b's renewal speaks through the port. */
export interface SpareRail extends FinancialRailAdapter {
  /** A link whose consent names these payees (at most 10), the person's details in this request only. */
  startSourceLinkWith(input: LinkContext, payees: readonly SparePayee[]): Promise<PartnerLinkSession>;
}

export function createSpareRail(options: SpareRailOptions): SpareRail {
  const {
    fetch,
    clock,
    ids,
    records = createMemorySpareRecords(),
    apiOrigin,
    authoriseOrigin,
    appId,
    apiKey,
    signingKey,
    clientId,
    webhookIssuer,
    legalEntityId,
    licenceRef,
    terms,
    openingCreditor,
    accountType = 'retail',
    linkMinutes = LINK_MINUTES,
    callTimeoutMs = CALL_TIMEOUT_MS,
  } = options;
  if (!isP256Key(signingKey, 'private')) throw new RangeError("Spare's signing key is an EC P-256 private key");
  const http = createSpareHttp({ fetch, clock, apiOrigin, appId, apiKey, signingKey, callTimeoutMs });
  const links = createSpareLinks({
    http,
    records,
    clock,
    terms,
    openingCreditor,
    authoriseOrigin,
    linkMinutes,
    accountType,
  });
  const payees = createSparePayees({ http, records, clock, ids });
  // A send takes at most its call, after a session call before it if one was due: past both, its answer isn't coming.
  const payments = createSparePayments({
    http,
    records,
    clock,
    mandateOf: links.mandateOf,
    inFlightMs: 2 * callTimeoutMs,
  });
  const events = createSpareEvents({
    fetch,
    clock,
    apiOrigin,
    clientId,
    issuer: webhookIssuer,
    callTimeoutMs,
    instructionOf: (transactionId) => records.instructionOfTransaction(transactionId),
  });

  return {
    identity: { partner: SPARE_PARTNER, legalEntityId, licenceRef },
    authoriseOrigin,
    formOrigin: NO_FORM_ORIGIN,
    capabilities: () =>
      Promise.resolve({
        idempotentSubmission: false,
        beneficiaryRoutes: ['pass_through'],
        stablePayeeIdentity: false,
        consentRenewal: false,
      }),
    startSourceLink: (input) => links.start(input, []),
    // Not offered yet (the top of this file says why): refused before anything reaches Spare.
    startConsentRenewal: () => Promise.reject(new ConsentRenewalRefused('not_offered')),
    startSourceLinkWith: (input, named) => links.start(input, named),
    confirmSourceLink: (input) => links.confirm(input),
    getSourceState: (ref) => links.state(ref),
    registerBeneficiary: (input) => payees.register(input),
    getBeneficiaryState: (ref) => payees.state(ref),
    submitApprovedIntent: (intent) => payments.submit(intent),
    getExecution: (ref) => payments.lookup(ref),
    verifyEvent: (body, headers) => events.verify(body, headers),
    // Spare passes the bank's codes through as given (research §4): the standard's map (SPR-13 to confirm).
    blockOf: uaeBlockOf,
  };
}
