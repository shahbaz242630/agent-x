// Re-approving a bank account's consent with a new list of suppliers (Phase 5
// slice 5B3b; BR-13..BR-17; the use case is funding-source-renewals.ts):
//
// - `POST /v1/funding-sources/:id/renewals` with `supplierIds`, the whole new
//   list (a renewal replaces it): 202 with the step-up to sign in again for,
//   with a passkey. Admins.
// - `POST /v1/funding-sources/:id/renewals/confirm` with the step-up's ID and
//   the same list: 201 with the renewal and `authoriseUrl`, the partner's
//   page that takes the admin on to their bank. Admins.
// - `POST /v1/funding-sources/:id/renewals/:renewalId/refresh`, once back from
//   the bank: asks the partner, server to server, how it ended. 202 with the
//   renewal while the bank hasn't answered; 200 with it settled, and the
//   source as it now stands (on its new consent, once linked). Admins.
// - `GET /v1/funding-sources/:id/renewals`: the source's latest renewals,
//   newest first, and whom its consent in force lets the business pay:
//   `used` of `limit`, and which suppliers. Every member.
// Refusals: 409 RENEWAL_NOT_OFFERED (the partner can't renew yet),
// CONSENT_PAYEES_OPEN, CONSENT_PAYEE_LIMIT, RENEWAL_SUPPLIER_NOT_PAYABLE,
// RENEWAL_ALREADY_OPEN, RENEWAL_REFUSED_BY_PARTNER, SOURCE_NOT_USABLE; 403
// STEP_UP_FAILED; 404 NOT_FOUND; 503 PARTNER_UNAVAILABLE or INTEGRITY_FAILED.
import type { RenewalRecord } from '@agentx/core/modules/funding-sources';
import { isUnwritten } from '@agentx/platform/db';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { EVERY_MEMBER, memberInSessionOf, memberOf, need } from './access.ts';
import { API_SCHEMAS } from './api-schemas.ts';
import {
  type FundingSourceRenewals,
  MOST_RENEWAL_SUPPLIERS,
  RENEWAL_CONFIRM_OPERATION,
  RENEWAL_OPERATION,
  RENEWAL_REFRESH_OPERATION,
  RENEWING_ROLES,
} from './funding-source-renewals.ts';
import { SOURCE_SHOWN, sourceShownOf } from './funding-sources.ts';
import { answerAsked, answerRefusal, idempotentRequest } from './idempotent-writes.ts';
import { NOTHING, NOTHING_BODY_LIMIT, STEP_UP_CONFIRM, stepUpAsked } from './route-schemas.ts';

/** The most a renewal's body may be: its most suppliers' IDs (38 bytes each, quoted, with a comma) and a step-up's. */
const RENEWAL_BODY_LIMIT = 4096;

const RENEWAL = z
  .object({
    id: z.uuid().describe('The renewal, by its ID.'),
    status: z
      .enum(['open', 'linked', 'rejected', 'expired', 'unknown'])
      .describe(
        'open until the partner says how it ended: linked (the account moved to the new approval), rejected at the ' +
          'bank, expired before it was approved, or unknown to the partner.',
      ),
    supplierIds: z.array(z.uuid()).describe('Every supplier the new approval is to name, as chosen.'),
    startedBy: z.uuid().describe('The membership of the admin who started it.'),
    expiresAt: z.iso.datetime().describe('When the partner stops waiting for the bank.'),
    createdAt: z.iso.datetime().describe('When it was started.'),
    settledAt: z.iso.datetime().nullable().describe('When Agent X learnt how it ended; null while open.'),
  })
  .register(API_SCHEMAS, {
    id: 'FundingSourceRenewal',
    description: 'A request to the bank to approve a new list of suppliers for the organisation’s bank account.',
  });

const renewalOf = (renewal: RenewalRecord) => ({
  id: renewal.id,
  status: renewal.outcome,
  supplierIds: renewal.payees.map((payee) => payee.supplierId),
  startedBy: renewal.startedBy,
  expiresAt: renewal.expiresAt.toISOString(),
  createdAt: renewal.createdAt.toISOString(),
  settledAt: renewal.settledAt === null ? null : renewal.settledAt.toISOString(),
});

/** The whole new list: each supplier once, whatever its letters' case. */
const SUPPLIER_IDS = z
  .array(z.uuid())
  .min(1)
  .max(MOST_RENEWAL_SUPPLIERS)
  .superRefine((ids, context) => {
    if (new Set(ids.map((id) => id.toLowerCase())).size !== ids.length) {
      context.addIssue({ code: 'custom', message: 'Each supplier is named once.' });
    }
  })
  .describe(
    `Every supplier the bank’s new approval is to name, by ID: 1 to ${String(MOST_RENEWAL_SUPPLIERS)}, each once, ` +
      'within the limit the account’s approval shows. It replaces the whole list: name the suppliers it covers now ' +
      'that should stay. Each must be a verified supplier with bank details registered.',
  );

const SOURCE_ID = { id: z.uuid().describe('The source, by its ID.') };

const ASK_SCHEMA = {
  summary: 'Ask to send a new list of suppliers to the bank for approval, for one of your bank accounts',
  params: z.object(SOURCE_ID),
  body: z.strictObject({ supplierIds: SUPPLIER_IDS }).describe('The new list.'),
  response: {
    202: stepUpAsked(
      'FundingSourceRenewalAsked',
      'A new list of suppliers for a bank account, waiting for the admin to sign in again.',
    ),
  },
};

const CONFIRM_SCHEMA = {
  summary: 'Send the new list of suppliers to the bank for approval, once signed in again for it',
  params: z.object(SOURCE_ID),
  body: STEP_UP_CONFIRM.extend({ supplierIds: SUPPLIER_IDS }).describe(
    'The step-up signed in again for, and the list it was asked with.',
  ),
  response: {
    201: z
      .object({
        renewal: RENEWAL,
        authoriseUrl: z.url().describe('The partner’s page, which takes you on to your bank to approve the list.'),
      })
      .describe('The renewal, waiting for you at your bank.'),
  },
};

const RENEWAL_WITH_SOURCE = z.object({
  renewal: RENEWAL,
  source: SOURCE_SHOWN.describe('The bank account as it now stands: on its new approval, once linked.'),
});

const REFRESH_SCHEMA = {
  summary: 'Ask the partner how a new list of suppliers ended at the bank, once back from it',
  params: z.object({ ...SOURCE_ID, renewalId: z.uuid().describe('The renewal, by its ID.') }),
  body: NOTHING,
  response: {
    200: RENEWAL_WITH_SOURCE.describe('The renewal, settled, and the bank account as it now stands.'),
    202: RENEWAL_WITH_SOURCE.describe('The renewal, still waiting for the business at its bank: ask again later.'),
  },
};

const LIST_SCHEMA = {
  summary: 'A bank account’s new lists of suppliers, and whom its approval covers now',
  params: z.object(SOURCE_ID),
  response: {
    200: z
      .object({
        renewals: z.array(RENEWAL).describe('Its latest renewals, newest first: an open one, if any, is the first.'),
        consent: z
          .object({
            kind: z
              .enum(['listed', 'open', 'unknown'])
              .describe(
                'listed: the bank pays only the suppliers its approval names; open: any; unknown: not kept by ' +
                  'Agent X (linked before lists were kept), so the bank alone decides.',
              ),
            limit: z.int().nullable().describe('The most suppliers it may name; null unless listed.'),
            used: z.int().nullable().describe('How many it names; null unless listed.'),
            coveredSupplierIds: z
              .array(z.uuid())
              .describe(
                'The suppliers it names, as the renewal that made it chose them, while each is still paid to the ' +
                  'same bank details. Empty for an approval made at linking.',
              ),
          })
          .describe('Whom the bank account’s approval in force lets the business pay.'),
      })
      .describe('The renewals, and the approval in force.'),
  },
};

/** The routes. Without the use case they are still documented, and no one reaches them. */
export function registerFundingSourceRenewals(
  app: FastifyInstance,
  { renewals }: { renewals: FundingSourceRenewals | undefined },
) {
  const routes = app.withTypeProvider<ZodTypeProvider>();

  routes.post(
    '/v1/funding-sources/:id/renewals',
    {
      schema: ASK_SCHEMA,
      bodyLimit: RENEWAL_BODY_LIMIT,
      config: { access: [...RENEWING_ROLES], operation: RENEWAL_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(renewals).ask(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.supplierIds,
        request.id,
      );
      return answerAsked(written, request, reply);
    },
  );

  routes.post(
    '/v1/funding-sources/:id/renewals/confirm',
    {
      schema: CONFIRM_SCHEMA,
      bodyLimit: RENEWAL_BODY_LIMIT,
      config: { access: [...RENEWING_ROLES], operation: RENEWAL_CONFIRM_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(renewals).start(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body,
        request.id,
      );
      if (isUnwritten(written)) return answerRefusal(written, request, reply);
      return reply.code(201).send({ renewal: renewalOf(written.renewal), authoriseUrl: written.authoriseUrl });
    },
  );

  routes.post(
    '/v1/funding-sources/:id/renewals/:renewalId/refresh',
    {
      schema: REFRESH_SCHEMA,
      bodyLimit: NOTHING_BODY_LIMIT,
      config: { access: [...RENEWING_ROLES], operation: RENEWAL_REFRESH_OPERATION },
    },
    async (request, reply) => {
      const member = memberOf(request);
      const written = await need(renewals).refresh(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.params.renewalId,
        request.id,
      );
      if (isUnwritten(written)) return answerRefusal(written, request, reply);
      return reply.code(written.renewal.outcome === 'open' ? 202 : 200).send({
        renewal: renewalOf(written.renewal),
        source: sourceShownOf(written.source, written.consentExpiry),
      });
    },
  );

  routes.get(
    '/v1/funding-sources/:id/renewals',
    { schema: LIST_SCHEMA, config: { access: [...EVERY_MEMBER] } },
    async (request, reply) => {
      const { orgId } = memberOf(request);
      const read = await need(renewals).list(orgId, request.params.id, request.id);
      if (read.outcome === 'refused') return answerRefusal(read, request, reply);
      const { consent } = read;
      return {
        renewals: read.renewals.map(renewalOf),
        consent: { ...consent, coveredSupplierIds: [...consent.coveredSupplierIds] },
      };
    },
  );
}
