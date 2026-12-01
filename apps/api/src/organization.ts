// The organisation's freeze routes (Phase 3 D1, partner decisions 3, 10 and
// 11, D2 decisions 12 and 14; organization-changes.ts):
//
// - `POST /v1/organization/freeze`, the instant brake, with no step-up, an
//   admin's or an approver's (decision 12):
//   `pendingRequests`, `cancel` or `pause`, required (no default), and
//   `confirmed: true`, the console's are-you-sure (decision 11). 200 with
//   the organisation, FROZEN; one frozen already is answered as it is
//   (409 PENDING_REQUESTS_CANCELLED for a pause over a cancel).
// - `POST /v1/organization/unfreeze`, then `…/unfreeze/confirm` with the
//   step-up's ID once signed in again (a passkey), each with the same reason
//   and `pendingRequests`, `cancel` (a fresh start) or `pause` (an un-pause),
//   required (decision 14): 202 with the step-up, then 200 with the
//   organisation, ACTIVE. 409 ORG_NOT_FROZEN otherwise; 409
//   PENDING_REQUESTS_CANCELLED for an un-pause when its freeze cancelled
//   them. An admin's.
//
// Its trade licence number (Phase 5 5B3c; plan F6, P5-6; trade-licences.ts),
// which the hand-off puts on each payment (v2.2 of the standard):
// - `GET /v1/organization/trade-licence`, for every member: the number
//   standing, who set it and when; null for none set.
// - `POST /v1/organization/trade-licence` with `tradeLicence`, then
//   `…/trade-licence/confirm` with the same number and the step-up's ID once
//   signed in again (a passkey): 202 with the step-up, then 200 with the
//   number standing. 409 TRADE_LICENCE_UNCHANGED for the number already set.
//   An admin's.
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { isTradeLicence, TRADE_LICENCE_MOST, type TradeLicenceVersion } from '@agentx/core/modules/organizations';

import { EVERY_MEMBER, memberInSessionOf, need } from './access.ts';
import { API_SCHEMAS } from './api-schemas.ts';
import { answerRefusal, idempotentRequest } from './idempotent-writes.ts';
import {
  FREEZE_OPERATION,
  FREEZING_ROLES,
  type OrganizationChanges,
  type OrganizationChangeWrite,
  UNFREEZE_CONFIRM_OPERATION,
  UNFREEZE_OPERATION,
  UNFREEZE_REASON_MOST,
  unfreezeReason,
  UNFREEZING_ROLES,
} from './organization-changes.ts';
import { CHALLENGE_BODY_LIMIT, STEP_UP_SIGNED_IN, stepUpAsked } from './route-schemas.ts';
import { confirmedWith, statementVersion } from './statements.ts';
import { FREEZE_BODY, UNFREEZE_PENDING_REQUESTS } from './suspensions.ts';
import {
  TRADE_LICENCE_CONFIRM_OPERATION,
  TRADE_LICENCE_OPERATION,
  TRADE_LICENCE_ROLES,
  type TradeLicences,
  type TradeLicenceWrite,
} from './trade-licences.ts';

/** The most a freeze's body may be: a choice and a confirmation, with room to spare. */
const FREEZE_BODY_LIMIT = 96;

/** The most an unfreeze's body may be: its reason, each of 200 characters up to 4 code points, and a step-up's ID. */
const UNFREEZE_BODY_LIMIT = 10_240;

const ORGANIZATION = z
  .object({
    id: z.uuid().describe('The organisation, by its ID.'),
    status: z
      .enum(['ACTIVE', 'FROZEN'])
      .describe('ACTIVE, or FROZEN: no spend request is decided or approved; rejecting and cancelling go on.'),
  })
  .register(API_SCHEMAS, {
    id: 'OrganizationFreeze',
    description: 'The organisation, as a freeze or unfreeze left it.',
  });

const CHANGED = z.object({ organization: ORGANIZATION }).describe('The organisation as it now stands.');

/** An unfreeze's reason, checked as it is kept (unfreezeReason). */
const REASON = z
  .string()
  // UTF-16 units: each of its 200 characters sent as up to 4 code points, each astral (UNFREEZE_BODY_LIMIT).
  .max(UNFREEZE_REASON_MOST * 8)
  .superRefine((reason, context) => {
    for (const problem of unfreezeReason(reason).problems) context.addIssue({ code: 'custom', message: problem });
  })
  .describe(
    `Why you unfreeze it: 1 to ${String(UNFREEZE_REASON_MOST)} characters on one line, with no phone or account numbers (it is kept for good).`,
  );

const FREEZE_SCHEMA = {
  summary: 'Freeze your organisation: the brake, at once and with no step-up, its pending requests cancelled or held',
  body: FREEZE_BODY.extend({ statementVersion: statementVersion('freeze') }),
  response: { 200: CHANGED },
};

const UNFREEZE_SCHEMA = {
  summary: 'Ask to unfreeze your organisation, with your reason',
  body: z
    .strictObject({ reason: REASON, pendingRequests: UNFREEZE_PENDING_REQUESTS })
    .describe('Why it is unfrozen, and what happens to its held requests.'),
  response: {
    202: stepUpAsked(
      'OrganizationUnfreezeAsked',
      'Unfreezing the organisation, waiting for the admin to sign in again.',
    ),
  },
};

const UNFREEZE_CONFIRM_SCHEMA = {
  summary: 'Unfreeze your organisation, once signed in again for it',
  body: z
    .strictObject({
      reason: REASON,
      pendingRequests: UNFREEZE_PENDING_REQUESTS,
      stepUpChallengeId: STEP_UP_SIGNED_IN,
      statementVersion: statementVersion('unfreeze'),
    })
    .describe('The same reason and choice as asked with, the step-up signed in again for, and the words’ version.'),
  response: { 200: CHANGED },
};

/** The most a trade licence's body may be: its number of 40 ASCII characters, with room to spare. */
const TRADE_LICENCE_BODY_LIMIT = 256;

/** A trade licence number as an admin sets it, held to 0125's check before anything is asked. */
const TRADE_LICENCE_NUMBER = z
  .string()
  .max(TRADE_LICENCE_MOST)
  .superRefine((text, context) => {
    if (!isTradeLicence(text)) {
      context.addIssue({
        code: 'custom',
        message: `must be 1 to ${String(TRADE_LICENCE_MOST)} letters, digits, '-' or '/', starting with a letter or digit`,
      });
    }
  })
  .describe(
    `The organisation's trade licence number, as its licence shows it: 1 to ${String(TRADE_LICENCE_MOST)} letters, ` +
      "digits, '-' or '/', starting with a letter or digit (such as CN-1234567).",
  );

const TRADE_LICENCE_SHOWN = z
  .object({
    tradeLicence: z
      .object({
        number: z.string().describe('The number, as the admin entered it.'),
        setBy: z.uuid().describe('The admin who set it.'),
        setAt: z.iso.datetime().describe('When it was set.'),
      })
      .nullable()
      .describe('The number standing now, which goes on each payment to the bank; null for none set.'),
  })
  .register(API_SCHEMAS, {
    id: 'OrganizationTradeLicence',
    description:
      "The organisation's trade licence number: v2.2 of the UAE Open Finance standard carries it on each payment.",
  });

const TRADE_LICENCE_READ_SCHEMA = {
  summary: "Your organisation's trade licence number",
  response: { 200: TRADE_LICENCE_SHOWN },
};

const TRADE_LICENCE_SCHEMA = {
  summary: "Ask to set your organisation's trade licence number",
  body: z.strictObject({ tradeLicence: TRADE_LICENCE_NUMBER }).describe('The number to set.'),
  response: {
    202: stepUpAsked(
      'OrganizationTradeLicenceAsked',
      "Setting the organisation's trade licence number, waiting for the admin to sign in again.",
    ),
  },
};

const TRADE_LICENCE_CONFIRM_SCHEMA = {
  summary: "Set your organisation's trade licence number, once signed in again for it",
  body: z
    .strictObject({ tradeLicence: TRADE_LICENCE_NUMBER, stepUpChallengeId: STEP_UP_SIGNED_IN })
    .describe('The same number as asked with, and the step-up signed in again for.'),
  response: { 200: TRADE_LICENCE_SHOWN.describe('The number standing now: the one just set.') },
};

/** A version as the routes show it. */
const shownLicence = (version: TradeLicenceVersion | null) => ({
  tradeLicence:
    version === null ? null : { number: version.licence, setBy: version.setBy, setAt: version.setAt.toISOString() },
});

/**
 * The organisation's freeze and trade licence routes. `changes` and `tradeLicences` do them; without one its routes
 * are still documented, and no one reaches them.
 */
export function registerOrganization(
  app: FastifyInstance,
  { changes, tradeLicences }: { changes: OrganizationChanges | undefined; tradeLicences: TradeLicences | undefined },
) {
  const routes = app.withTypeProvider<ZodTypeProvider>();

  /** A trade licence write's answer: 200 with the number standing, 202 with a step-up, or its refusal. */
  const licenceAnswer = (
    written: TradeLicenceWrite,
    request: Parameters<typeof answerRefusal>[1],
    reply: Parameters<typeof answerRefusal>[2],
  ) => {
    if (written.outcome === 'set') return reply.code(200).send(shownLicence(written.tradeLicence));
    if (written.outcome === 'asked') return reply.code(202).send({ stepUpChallengeId: written.stepUpChallengeId });
    return answerRefusal(written, request, reply);
  };

  routes.get(
    '/v1/organization/trade-licence',
    { schema: TRADE_LICENCE_READ_SCHEMA, config: { access: [...EVERY_MEMBER] } },
    async (request, reply) => {
      const read = await need(tradeLicences).read(memberInSessionOf(request), request.id);
      return read.outcome === 'read' ? shownLicence(read.tradeLicence) : answerRefusal(read, request, reply);
    },
  );

  routes.post(
    '/v1/organization/trade-licence',
    {
      schema: TRADE_LICENCE_SCHEMA,
      bodyLimit: TRADE_LICENCE_BODY_LIMIT,
      config: { access: [...TRADE_LICENCE_ROLES], operation: TRADE_LICENCE_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(tradeLicences).ask(
        member,
        idempotentRequest(request, member.orgId),
        request.body.tradeLicence,
        request.id,
      );
      return licenceAnswer(written, request, reply);
    },
  );

  routes.post(
    '/v1/organization/trade-licence/confirm',
    {
      schema: TRADE_LICENCE_CONFIRM_SCHEMA,
      bodyLimit: TRADE_LICENCE_BODY_LIMIT + CHALLENGE_BODY_LIMIT,
      config: { access: [...TRADE_LICENCE_ROLES], operation: TRADE_LICENCE_CONFIRM_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(tradeLicences).confirm(
        member,
        idempotentRequest(request, member.orgId),
        { stepUpChallengeId: request.body.stepUpChallengeId, licence: request.body.tradeLicence },
        request.id,
      );
      return licenceAnswer(written, request, reply);
    },
  );

  /** A write's answer: 200 with the organisation, 202 with a step-up, or its refusal. */
  const answer = (
    written: OrganizationChangeWrite,
    request: Parameters<typeof answerRefusal>[1],
    reply: Parameters<typeof answerRefusal>[2],
  ) => {
    if (written.outcome === 'changed') return reply.code(200).send({ organization: written.organization });
    if (written.outcome === 'asked') return reply.code(202).send({ stepUpChallengeId: written.stepUpChallengeId });
    return answerRefusal(written, request, reply);
  };

  routes.post(
    '/v1/organization/freeze',
    {
      schema: FREEZE_SCHEMA,
      bodyLimit: FREEZE_BODY_LIMIT,
      config: { access: [...FREEZING_ROLES], operation: FREEZE_OPERATION, statements: confirmedWith('freeze') },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(changes).freeze(
        member,
        idempotentRequest(request, member.orgId),
        request.body.pendingRequests,
        request.id,
      );
      return answer(written, request, reply);
    },
  );

  routes.post(
    '/v1/organization/unfreeze',
    {
      schema: UNFREEZE_SCHEMA,
      bodyLimit: UNFREEZE_BODY_LIMIT,
      config: { access: [...UNFREEZING_ROLES], operation: UNFREEZE_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(changes).unfreeze(
        member,
        idempotentRequest(request, member.orgId),
        { reason: unfreezeReason(request.body.reason).note, pendingRequests: request.body.pendingRequests },
        request.id,
      );
      return answer(written, request, reply);
    },
  );

  routes.post(
    '/v1/organization/unfreeze/confirm',
    {
      schema: UNFREEZE_CONFIRM_SCHEMA,
      bodyLimit: UNFREEZE_BODY_LIMIT + CHALLENGE_BODY_LIMIT,
      config: {
        access: [...UNFREEZING_ROLES],
        operation: UNFREEZE_CONFIRM_OPERATION,
        statements: confirmedWith('unfreeze'),
      },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const written = await need(changes).unfreezeConfirm(
        member,
        idempotentRequest(request, member.orgId),
        {
          stepUpChallengeId: request.body.stepUpChallengeId,
          reason: unfreezeReason(request.body.reason).note,
          pendingRequests: request.body.pendingRequests,
        },
        request.id,
      );
      return answer(written, request, reply);
    },
  );
}
