// The organisation's bank account, linked through the payment partner (PRD
// §2.3, §7.1, SEC-PTR-08; Phase 1 D2-3b).
//
// - `POST /v1/funding-sources/link-sessions`: starts a link at the partner:
//   201 with the link and `authoriseUrl`, the partner's page that takes the
//   admin on to their bank. Admins.
// - `POST /v1/funding-sources/link-sessions/:linkId/confirm`, once back from
//   the bank, with `consentExpiry` (`cancel` or `pause`, required: decision
//   21, E7): asks the partner, server to server, how the link ended. 202 with
//   the link while the business hasn't finished at its bank; 200 with the
//   link, settled, and the source it made, if it made one, its choice kept. Admins.
// - `POST /v1/funding-sources/:id/consent-expiry` (E7): an admin's choice
//   for when its consent runs out, `cancel` or `pause` (hold until renewed):
//   200 with the source and its choice; the same choice answered as it is; a
//   hold once the consent ran out under a cancel 409 PENDING_REQUESTS_CANCELLED,
//   a cancel then cancels them at once; an ended source 409 SOURCE_NOT_USABLE.
// - `GET /v1/funding-sources?after=&limit=` and `/v1/funding-sources/:id`
//   (D2-4a): the sources as Agent X holds them, ENDED ones too, each verified
//   against its signed state; one source with its consent-expiry choice (E7). Every member.
// - `POST /v1/funding-sources/:id/refresh` (D2-4a): asks the partner, server
//   to server, how the source stands now, and answers it brought up to that.
//   Admins.
// - `POST /v1/funding-sources/:id/suspend` (D2-4b): the brake, at once and
//   with no step-up, with `pendingRequests`, `cancel` or `pause`, required
//   (Phase 3 decision 7): 200 with the source, SUSPENDED; one suspended or
//   ended already is answered as it is. Admins and finance approvers.
// - `POST /v1/funding-sources/:id/reactivate` with `pendingRequests`,
//   `cancel` (a fresh start) or `pause` (un-pause), required (E6-P6), then
//   `…/reactivate/confirm` with the same choice and the step-up's ID once
//   signed in again (a passkey) (D2-4b): 202 with the step-up, then 200 with
//   the source, ACTIVE. 409 SOURCE_NOT_SUSPENDED for one that isn't
//   suspended; 409 PENDING_REQUESTS_CANCELLED for an un-pause its suspension
//   cancelled. Admins.
// - `…/:id/renewals` (Phase 5 5B3b): a new list of suppliers for its bank
//   consent, in funding-source-renewal-routes.ts.
// Refusals: 503 PARTNER_UNAVAILABLE when the partner didn't answer (nothing
// was done; send it again) or none is set up; 409 LINK_STARTS_SPENT past the
// day's budget; 404 NOT_FOUND for a link or source not the organisation's;
// 503 INTEGRITY_FAILED when the caller's membership or a source can't be
// verified. The use cases are funding-source-links.ts, funding-source-reads.ts
// and funding-source-changes.ts.
import { type LinkRecord, MOST_SOURCES_A_PAGE, type SourceRecord } from '@agentx/core/modules/funding-sources';
import { PENDING_CHOICES, type PendingChoice } from '@agentx/core/modules/spend-requests';
import { isUnwritten } from '@agentx/platform/db';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { EVERY_MEMBER, memberInSessionOf, memberOf, need } from './access.ts';
import { API_SCHEMAS } from './api-schemas.ts';
import {
  type FundingSourceChanges,
  CONSENT_EXPIRY_OPERATION,
  CONSENT_EXPIRY_ROLES,
  REACTIVATE_CONFIRM_OPERATION,
  REACTIVATE_OPERATION,
  REACTIVATING_ROLES,
  REFRESH_OPERATION,
  REFRESHING_ROLES,
  type SourceChangeWrite,
  SUSPEND_OPERATION,
  SUSPENDING_ROLES,
} from './funding-source-changes.ts';
import {
  type FundingSourceLinks,
  LINK_CONFIRM_OPERATION,
  LINK_START_OPERATION,
  LINKING_ROLES,
} from './funding-source-links.ts';
import type { FundingSourceReads } from './funding-source-reads.ts';
import { answerAsked, answerRefusal, idempotentRequest } from './idempotent-writes.ts';
import {
  CHALLENGE_BODY_LIMIT,
  NEXT,
  UNCHECKED,
  NOTHING,
  NOTHING_BODY_LIMIT,
  pageQuery,
  STEP_UP_CONFIRM,
  stepUpAsked,
} from './route-schemas.ts';
import { confirmedWith, statementVersion } from './statements.ts';
import { SOURCE_REACTIVATE_BODY, SUSPEND_BODY, CHOICE_BODY_LIMIT } from './suspensions.ts';
import { CONSENT_EXPIRY } from './consent-expiry-choice.ts';

const LINK = z
  .object({
    id: z.uuid().describe('The link, by its ID.'),
    status: z
      .enum(['open', 'linked', 'rejected', 'expired', 'unknown'])
      .describe(
        'open until the partner says how it ended: linked, rejected at the bank, expired before it was approved, or unknown to the partner.',
      ),
    expiresAt: z.iso.datetime().describe('When the partner stops waiting for the bank.'),
    createdAt: z.iso.datetime().describe('When it was started.'),
    settledAt: z.iso.datetime().nullable().describe('When Agent X learnt how it ended; null while open.'),
    sourceId: z.uuid().nullable().describe('The source it made, once linked.'),
  })
  .register(API_SCHEMAS, { id: 'FundingSourceLink', description: 'A link to the organisation’s bank account.' });

const MINOR_UNITS = z.string().regex(/^[1-9][0-9]*$/);

const SOURCE = z
  .object({
    id: z.uuid().describe('The source, by its ID.'),
    status: z
      .enum(['ACTIVE', 'SUSPENDED', 'ENDED'])
      .describe('Agent X’s own: ACTIVE, SUSPENDED by the business, or ENDED once the partner says it is gone.'),
    availability: z
      .enum(['PENDING', 'ACTIVE', 'SUSPENDED', 'UNAVAILABLE'])
      .describe('The partner’s latest word: only an ACTIVE source, ACTIVE here too, may fund a request.'),
    consentStatus: z.string().describe('The partner’s own word for the bank’s consent, kept as evidence.'),
    consentExpiresAt: z.iso.datetime().describe('When the bank’s consent runs out.'),
    holderName: z.string().describe('The account holder, as the bank names it.'),
    accountType: z.enum(['retail', 'sme', 'corporate']).describe('What kind of account it is.'),
    hint: z.string().describe('The country and the last four characters of the account number, such as AE…6026.'),
    controls: z
      .object({
        currency: z.string().describe('The currency the limits are in.'),
        period: z
          .enum(['day', 'week', 'month', 'year'])
          .nullable()
          .describe('The period the bank counts over; null where it sets no limit per period.'),
        maxPaymentMinor: MINOR_UNITS.nullable().describe(
          'The most one payment may be, in minor units; null where the bank set none.',
        ),
        maxPeriodMinor: MINOR_UNITS.nullable().describe(
          'The most a period’s payments may add up to, in minor units; null where the bank set none.',
        ),
        maxPeriodPayments: z
          .int()
          .nullable()
          .describe('The most payments a period may hold; null where the bank set none.'),
      })
      .describe(
        'The limits the bank holds the consent to, whatever Agent X’s mandates say. A limit the bank set none of is null: Agent X checks nothing against it, and the bank still holds its own.',
      ),
  })
  .register(API_SCHEMAS, {
    id: 'FundingSource',
    description: 'The organisation’s bank account as Agent X holds it: never an account number or a balance.',
  });

/** A source with its admin's choice for when its consent runs out (E7): one source's read, and every change's answer. */
export const SOURCE_SHOWN = SOURCE.extend({
  consentExpiry: z
    .enum(PENDING_CHOICES)
    .nullable()
    .describe(
      'What its admin chose for its pending requests when its bank consent runs out: `cancel` or `pause` (hold until ' +
        'renewed); null: not chosen yet (linked before the choice), so they are cancelled.',
    ),
}).register(API_SCHEMAS, {
  id: 'FundingSourceShown',
  description: 'A bank account as Agent X holds it, with its consent-expiry choice.',
});

const START_SCHEMA = {
  summary: 'Start linking the organisation’s bank account',
  body: NOTHING,
  response: {
    201: z
      .object({
        link: LINK,
        authoriseUrl: z.url().describe('The partner’s page, which takes you on to your bank to approve the link.'),
      })
      .describe('The link, waiting for you at your bank.'),
  },
};

const LINK_WITH_SOURCE = z.object({
  link: LINK,
  source: SOURCE_SHOWN.nullable().describe(
    'The source the link made, with the consent-expiry choice kept for it: the first confirm’s, if another admin ' +
      'confirmed the link first with another choice. Null unless it is linked.',
  ),
});

/** The consent-expiry choice, with the version of its words shown (CO3). */
const CONSENT_EXPIRY_FIELDS = { consentExpiry: CONSENT_EXPIRY, statementVersion: statementVersion('consent_expiry') };

/** A link's confirm: the admin's choice for when the source's consent runs out, kept if it links (decision 21). */
const CONFIRM_BODY = z.strictObject(CONSENT_EXPIRY_FIELDS).describe('The admin’s consent-expiry choice.');

const CONFIRM_SCHEMA = {
  summary: 'Ask the partner how the link ended, once back from the bank',
  params: z.object({ linkId: z.uuid().describe('The link, by its ID.') }),
  body: CONFIRM_BODY,
  response: {
    200: LINK_WITH_SOURCE.describe('The link, settled, and the source it made, if it made one.'),
    202: LINK_WITH_SOURCE.describe('The link, still waiting for the business at its bank: ask again later.'),
  },
};

const linkOf = (link: LinkRecord) => ({
  id: link.id,
  status: link.outcome,
  expiresAt: link.expiresAt.toISOString(),
  createdAt: link.createdAt.toISOString(),
  settledAt: link.settledAt === null ? null : link.settledAt.toISOString(),
  sourceId: link.sourceId,
});

const sourceOf = (source: SourceRecord) => ({
  id: source.id,
  status: source.status,
  availability: source.availability,
  consentStatus: source.consentStatus,
  consentExpiresAt: source.consentExpiresAt.toISOString(),
  holderName: source.summary.holderName,
  accountType: source.summary.accountType,
  hint: source.summary.hint,
  controls: {
    currency: source.controls.currency,
    period: source.controls.period,
    maxPaymentMinor: source.controls.maxPaymentMinor?.toString() ?? null,
    maxPeriodMinor: source.controls.maxPeriodMinor?.toString() ?? null,
    maxPeriodPayments: source.controls.maxPeriodPayments,
  },
});

export const sourceShownOf = (source: SourceRecord, consentExpiry: PendingChoice | null) => ({
  ...sourceOf(source),
  consentExpiry,
});

const PAGE = pageQuery(MOST_SOURCES_A_PAGE);

const LIST_SCHEMA = {
  summary: "Your organisation's bank accounts",
  querystring: PAGE,
  response: {
    200: z
      .object({
        sources: z.array(SOURCE_SHOWN).describe('The sources, in order of ID, each with its consent-expiry choice.'),
        next: NEXT,
        unchecked: UNCHECKED,
      })
      .describe('A page of sources, each as its signed state says.'),
  },
};

const SOURCE_ID = z.object({ id: z.uuid().describe('The source, by its ID.') });

const SHOW_SCHEMA = {
  summary: 'One of your organisation’s bank accounts',
  params: SOURCE_ID,
  response: { 200: SOURCE_SHOWN },
};

const REFRESH_SCHEMA = {
  summary: 'Ask the partner how a bank account stands now',
  params: SOURCE_ID,
  body: NOTHING,
  response: { 200: SOURCE_SHOWN.describe('The source, brought up to the partner’s answer.') },
};

const SOURCE_CHANGED = SOURCE_SHOWN.describe('The source, as the change left it.');

const CONSENT_EXPIRY_SCHEMA = {
  summary: 'Choose what happens to a bank account’s pending requests when its consent runs out',
  params: SOURCE_ID,
  body: z.strictObject(CONSENT_EXPIRY_FIELDS).describe('The admin’s choice.'),
  response: { 200: SOURCE_CHANGED },
};

const SUSPEND_SCHEMA = {
  summary: 'Suspend a bank account: the brake, at once and with no step-up, its pending requests cancelled or paused',
  params: SOURCE_ID,
  body: SUSPEND_BODY.extend({ statementVersion: statementVersion('suspend') }),
  response: { 200: SOURCE_CHANGED },
};

const REACTIVATION_ASKED = stepUpAsked(
  'FundingSourceReactivationAsked',
  'Reactivating a bank account, waiting for the admin to sign in again.',
);

const REACTIVATE_SCHEMA = {
  summary: 'Ask to reactivate a suspended bank account, its held requests cancelled or un-paused',
  params: SOURCE_ID,
  body: SOURCE_REACTIVATE_BODY,
  response: { 202: REACTIVATION_ASKED },
};

const REACTIVATE_CONFIRM_SCHEMA = {
  summary: 'Reactivate the bank account, once signed in again for it',
  params: SOURCE_ID,
  body: STEP_UP_CONFIRM.extend({
    ...SOURCE_REACTIVATE_BODY.shape,
    statementVersion: statementVersion('source_reactivate'),
  }).describe('The step-up signed in again for, the choice it was asked with, and its words’ version.'),
  response: { 200: SOURCE_CHANGED },
};

/** The routes. Each use case does its own; without one they are still documented, and no one reaches them. */
export function registerFundingSources(
  app: FastifyInstance,
  {
    links,
    reads,
    changes,
  }: {
    links: FundingSourceLinks | undefined;
    reads: FundingSourceReads | undefined;
    changes: FundingSourceChanges | undefined;
  },
) {
  const routes = app.withTypeProvider<ZodTypeProvider>();

  /** Answers a change: the source as it now stands, a step-up asked, or a refusal. */
  const answerChange = (written: SourceChangeWrite, request: FastifyRequest, reply: FastifyReply) => {
    if (written.outcome === 'changed')
      return reply.code(200).send(sourceShownOf(written.source, written.consentExpiry));
    return answerAsked(written, request, reply);
  };

  routes.post(
    '/v1/funding-sources/link-sessions',
    {
      schema: START_SCHEMA,
      bodyLimit: NOTHING_BODY_LIMIT,
      config: { access: [...LINKING_ROLES], operation: LINK_START_OPERATION },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(links).start(member, idempotentRequest(request, member.orgId), request.id);
      if (isUnwritten(written)) return answerRefusal(written, request, reply);
      return reply.code(201).send({ link: linkOf(written.link), authoriseUrl: written.authoriseUrl });
    },
  );

  routes.post(
    '/v1/funding-sources/link-sessions/:linkId/confirm',
    {
      schema: CONFIRM_SCHEMA,
      bodyLimit: CHOICE_BODY_LIMIT,
      config: {
        access: [...LINKING_ROLES],
        operation: LINK_CONFIRM_OPERATION,
        statements: confirmedWith('consent_expiry'),
      },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(links).confirm(
        member,
        idempotentRequest(request, member.orgId),
        request.params.linkId,
        request.body.consentExpiry,
        request.id,
      );
      if (isUnwritten(written)) return answerRefusal(written, request, reply);
      return reply.code(written.link.outcome === 'open' ? 202 : 200).send({
        link: linkOf(written.link),
        source: written.source === null ? null : sourceShownOf(written.source, written.consentExpiry),
      });
    },
  );
  routes.get(
    '/v1/funding-sources',
    { schema: LIST_SCHEMA, config: { access: [...EVERY_MEMBER] } },
    async (request, reply) => {
      const { orgId } = memberOf(request);
      const listed = await need(reads).list(
        orgId,
        { after: request.query.after ?? null, limit: request.query.limit ?? MOST_SOURCES_A_PAGE },
        request.id,
      );
      if (listed.outcome === 'refused') return answerRefusal(listed, request, reply);
      return {
        sources: listed.sources.map(({ source, consentExpiry }) => sourceShownOf(source, consentExpiry)),
        next: listed.next,
        unchecked: [...listed.unchecked],
      };
    },
  );

  routes.get(
    '/v1/funding-sources/:id',
    { schema: SHOW_SCHEMA, config: { access: [...EVERY_MEMBER] } },
    async (request, reply) => {
      const { orgId } = memberOf(request);
      const found = await need(reads).show(orgId, request.params.id, request.id);
      if (found.outcome === 'refused') return answerRefusal(found, request, reply);
      return sourceShownOf(found.source, found.consentExpiry);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/refresh',
    {
      schema: REFRESH_SCHEMA,
      bodyLimit: NOTHING_BODY_LIMIT,
      config: { access: [...REFRESHING_ROLES], operation: REFRESH_OPERATION },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(changes).refresh(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.id,
      );
      return answerChange(written, request, reply);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/suspend',
    {
      schema: SUSPEND_SCHEMA,
      bodyLimit: CHOICE_BODY_LIMIT,
      config: { access: [...SUSPENDING_ROLES], operation: SUSPEND_OPERATION, statements: confirmedWith('suspend') },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(changes).suspend(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.pendingRequests,
        request.id,
      );
      return answerChange(written, request, reply);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/consent-expiry',
    {
      schema: CONSENT_EXPIRY_SCHEMA,
      bodyLimit: CHOICE_BODY_LIMIT,
      config: {
        access: [...CONSENT_EXPIRY_ROLES],
        operation: CONSENT_EXPIRY_OPERATION,
        statements: confirmedWith('consent_expiry'),
      },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(changes).chooseConsentExpiry(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.consentExpiry,
        request.id,
      );
      return answerChange(written, request, reply);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/reactivate',
    {
      schema: REACTIVATE_SCHEMA,
      bodyLimit: CHOICE_BODY_LIMIT,
      config: { access: [...REACTIVATING_ROLES], operation: REACTIVATE_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(changes).reactivate(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.pendingRequests,
        request.id,
      );
      return answerChange(written, request, reply);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/reactivate/confirm',
    {
      schema: REACTIVATE_CONFIRM_SCHEMA,
      bodyLimit: CHALLENGE_BODY_LIMIT,
      config: {
        access: [...REACTIVATING_ROLES],
        operation: REACTIVATE_CONFIRM_OPERATION,
        statements: confirmedWith('source_reactivate'),
      },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(changes).reactivateConfirm(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body,
        request.id,
      );
      return answerChange(written, request, reply);
    },
  );
}
