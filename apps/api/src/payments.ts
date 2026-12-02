// A payment's routes (Phase 4 gate H10; partner decision 38 and its S145
// heads-up): two admins mark an UNKNOWN payment failed on their bank's
// written word (payment-marks.ts), each step asked, then confirmed with a
// passkey. The payment is named by its ID, as the admins' emails and the
// audit log name it.
//
// - `POST /v1/payments/{id}/failure-proposal`, with the bank's evidence
//   reference and the consequence confirmed: 202 with the step-up; `…/confirm`:
//   201, the proposal OPEN, the payment as it was.
// - `…/failure-proposal/approve`, with the consequence confirmed: 202 with the
//   step-up and the proposal it confirms; `…/approve/confirm`: 200, the
//   payment FAILED.
// - `…/failure-proposal/withdraw`: 202 with the step-up; `…/withdraw/confirm`:
//   200, the proposal WITHDRAWN.
// 409 PAYMENT_NOT_UNKNOWN, PAYMENT_TOO_RECENT, FAILURE_PROPOSAL_OPEN,
// NO_FAILURE_PROPOSAL, FAILURE_PROPOSAL_TOO_RECENT; 403 FAILURE_PROPOSAL_YOURS;
// 404 for none of the organisation's.
//
// LP11 (Phase 5, BR-17): `…/paid-proposal…` the same steps, to mark it paid,
// naming the payment partner's own ID for the payment (`partnerRef`) beside
// the bank's reference: the approve's confirm answers 200, the payment
// SUCCEEDED; 409 PARTNER_REF_MISMATCH where the payment holds another. Either
// kind's proposal open refuses the other (FAILURE_PROPOSAL_OPEN). Its supplier
// is emailed only once the bank's own word agrees (partner S228).
//
// `POST /v1/payments/{id}/case-reference` (5E2, LP9; payment-case-references.ts):
// an admin adds the payment partner's case reference for a refund or dispute,
// in one step, no passkey: a note, nothing about the payment changes. 201 with
// it as kept; 404 for none of the organisation's; 409 CASE_REFERENCES_FULL.
//
// The team's reads (Phase 6 C1; payment-reads.ts), for every role, no step-up:
// `GET /v1/payments` newest first, all or one group (`status`);
// `GET /v1/payments/exceptions` the exception list (BR-17): every UNKNOWN
// payment, and every settled one the bank's word on it still contradicts; and
// `GET /v1/payments/{id}` in full, with where marking it failed stands and its
// history. Each names the supplier it was handed off to pay by ID and the name
// those details gave it, and never the payee's reference or the consent.
import { MOST_PAYMENTS_A_PAGE } from '@agentx/core/modules/outcomes';
import { PAYMENT_BLOCKS } from '@agentx/core/modules/providers';
import { FAILURE_PROPOSAL, type FailureProposalRecord, TRANSACTION } from '@agentx/core/modules/transactions';
import { isUnwritten } from '@agentx/platform/db';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { EVERY_MEMBER, memberInSessionOf, need } from './access.ts';
import { API_SCHEMAS } from './api-schemas.ts';
import { answerAsked, answerRefusal, idempotentRequest } from './idempotent-writes.ts';
import {
  CASE_REFERENCE,
  CASE_REFERENCE_OPERATION,
  MOST_CASE_REFERENCES,
  type PaymentCaseReferences,
} from './payment-case-references.ts';
import { confirmedWith, type StatementId, statementVersion } from './statements.ts';
import {
  APPROVE_CONFIRM_OPERATION,
  APPROVE_OPERATION,
  EVIDENCE_REFERENCE,
  MARK_FAILED_CONFIRMED,
  MARK_FAILED_STATEMENT,
  MARK_PAID_CONFIRMED,
  MARK_PAID_STATEMENT,
  MARKING_ROLES,
  PAID_APPROVE_CONFIRM_OPERATION,
  PAID_APPROVE_OPERATION,
  PAID_PROPOSE_CONFIRM_OPERATION,
  PAID_PROPOSE_OPERATION,
  PAID_WITHDRAW_CONFIRM_OPERATION,
  PAID_WITHDRAW_OPERATION,
  PARTNER_REFERENCE,
  type PaymentMarks,
  PROPOSE_CONFIRM_OPERATION,
  PROPOSE_OPERATION,
  WITHDRAW_CONFIRM_OPERATION,
  WITHDRAW_OPERATION,
} from './payment-marks.ts';
import {
  PAYMENT_GROUPS,
  type PaymentFound,
  type PaymentGroup,
  type PaymentReads,
  type PaymentShown,
  TIMELINE_MOST,
} from './payment-reads.ts';
import {
  CHALLENGE_BODY_LIMIT,
  NEXT,
  NOTHING,
  NOTHING_BODY_LIMIT,
  pageQuery,
  STEP_UP_CONFIRM,
  STEP_UP_SIGNED_IN,
  stepUpAsked,
  stepUpAskedWith,
  UNCHECKED,
} from './route-schemas.ts';

const PAYMENT_ID = z.object({
  id: z.uuid().describe('The payment, by its ID, as its emails and the audit log name it.'),
});

/** The most a step's body may be: a reference of 64, the confirmation, a challenge's ID, with room to spare. */
const MARK_BODY_LIMIT = 512;

const CASE_REF = z
  .string()
  .regex(CASE_REFERENCE, 'The case reference is 3 to 64 letters, digits and . _ / -, starting with a letter or digit.')
  .describe(
    'The payment partner’s reference for its refund or dispute case: 3 to 64 letters, digits and . _ / -. Agent X can’t check it; it is kept in the audit log.',
  );

const CASE_REFERENCE_SCHEMA = {
  summary: 'Add the payment partner’s case reference for a refund or dispute to a payment',
  params: PAYMENT_ID,
  body: z.strictObject({ caseRef: CASE_REF }),
  response: {
    201: z
      .object({ paymentId: z.uuid().describe('The payment.'), caseRef: z.string().describe('The reference, as kept.') })
      .describe(
        `Kept: it shows on the payment and in its evidence. At most ${String(MOST_CASE_REFERENCES)} a payment.`,
      ),
  },
};

const EVIDENCE_PATTERN = z
  .string()
  .regex(
    EVIDENCE_REFERENCE,
    'The bank’s reference is 3 to 64 letters, digits and . _ / -, starting with a letter or digit.',
  );

const PARTNER_REF = z
  .string()
  .regex(PARTNER_REFERENCE, 'The payment partner’s reference is 1 to 128 visible characters, no spaces.')
  .describe(
    'The payment partner’s own ID for the payment, as your bank or the payment partner gives it (on a statement, or in its own view): which of its payments this was. Where the payment already shows one, only that one. Agent X can’t check it until the bank check reads it.',
  );

const PROPOSAL = z
  .object({
    id: z.uuid().describe('The proposal.'),
    paymentId: z.uuid().describe('The payment it is for.'),
    marks: z
      .enum(['FAILED', 'SUCCEEDED'])
      .describe('What confirming it moves the payment to: FAILED (marked failed) or SUCCEEDED (marked paid).'),
    evidenceRef: z.string().describe('The bank’s reference the proposing admin gave.'),
    partnerRef: z
      .string()
      .nullable()
      .describe(
        'The payment partner’s own ID for the payment, on a proposal to mark it paid; null on one to mark it failed.',
      ),
    proposedBy: z.uuid().describe('The proposing admin, by their user ID.'),
    status: z
      .enum(FAILURE_PROPOSAL.states)
      .describe(
        'OPEN, waiting for a second admin; WITHDRAWN; CONFIRMED, the payment marked; or ENDED, the bank’s answer came first.',
      ),
    proposedAt: z.iso.datetime().describe('When it was proposed.'),
  })
  .register(API_SCHEMAS, {
    id: 'FailureProposal',
    description: 'An admin’s proposal to mark a payment failed, or paid (LP11).',
  });

const shown = (proposal: FailureProposalRecord) => ({
  id: proposal.id,
  paymentId: proposal.transactionId,
  marks: proposal.marks,
  evidenceRef: proposal.evidenceRef,
  partnerRef: proposal.partnerRef,
  proposedBy: proposal.proposedBy,
  status: proposal.status,
  proposedAt: proposal.createdAt.toISOString(),
});

/** One mark's steps as the routes name them: failed (H10) or paid (LP11). */
interface MarkRoutes {
  readonly path: 'failure-proposal' | 'paid-proposal';
  /** What the payment is marked, in the routes' words. */
  readonly what: 'failed' | 'paid';
  readonly status: 'FAILED' | 'SUCCEEDED';
  readonly statement: StatementId;
  readonly confirmed: string;
  readonly words: string;
  /** Its own names for the schemas the contract registers. */
  readonly names: {
    readonly asked: string;
    readonly approveAsked: string;
    readonly withdrawAsked: string;
    readonly marked: string;
  };
  /** The bank's reference: what it is the bank's statement of. */
  readonly evidence: string;
  readonly markedMeans: string;
  readonly operations: {
    readonly propose: string;
    readonly proposeConfirm: string;
    readonly approve: string;
    readonly approveConfirm: string;
    readonly withdraw: string;
    readonly withdrawConfirm: string;
  };
}

const MARK_ROUTES: readonly MarkRoutes[] = [
  {
    path: 'failure-proposal',
    what: 'failed',
    status: 'FAILED',
    statement: 'mark_failed',
    confirmed: MARK_FAILED_CONFIRMED,
    words: MARK_FAILED_STATEMENT,
    names: {
      asked: 'FailureProposalAsked',
      approveAsked: 'FailureProposalApproveAsked',
      withdrawAsked: 'FailureProposalWithdrawAsked',
      marked: 'PaymentMarkedFailed',
    },
    evidence:
      'Your bank’s reference for its written statement that it never accepted the payment: 3 to 64 letters, digits and . _ / -. Agent X can’t check it; it is kept in the audit log.',
    markedMeans: 'FAILED: its money and its invoice are free again.',
    operations: {
      propose: PROPOSE_OPERATION,
      proposeConfirm: PROPOSE_CONFIRM_OPERATION,
      approve: APPROVE_OPERATION,
      approveConfirm: APPROVE_CONFIRM_OPERATION,
      withdraw: WITHDRAW_OPERATION,
      withdrawConfirm: WITHDRAW_CONFIRM_OPERATION,
    },
  },
  {
    path: 'paid-proposal',
    what: 'paid',
    status: 'SUCCEEDED',
    statement: 'mark_paid',
    confirmed: MARK_PAID_CONFIRMED,
    words: MARK_PAID_STATEMENT,
    names: {
      asked: 'PaidProposalAsked',
      approveAsked: 'PaidProposalApproveAsked',
      withdrawAsked: 'PaidProposalWithdrawAsked',
      marked: 'PaymentMarkedPaid',
    },
    evidence:
      'Your bank’s reference for its written confirmation that the money left your account: 3 to 64 letters, digits and . _ / -. Agent X can’t check it; it is kept in the audit log.',
    markedMeans: 'SUCCEEDED: its money counts as spent; its supplier is emailed once the bank’s own records agree.',
    operations: {
      propose: PAID_PROPOSE_OPERATION,
      proposeConfirm: PAID_PROPOSE_CONFIRM_OPERATION,
      approve: PAID_APPROVE_OPERATION,
      approveConfirm: PAID_APPROVE_CONFIRM_OPERATION,
      withdraw: PAID_WITHDRAW_OPERATION,
      withdrawConfirm: PAID_WITHDRAW_CONFIRM_OPERATION,
    },
  },
];

/** A mark's six schemas, in its own words. */
function markSchemas(mark: MarkRoutes) {
  const { what } = mark;
  const evidence = EVIDENCE_PATTERN.describe(mark.evidence);
  const confirmed = z.literal(mark.confirmed).describe(`What you confirm: ${mark.words}`);
  // The version of the words a confirm was shown (CO3), sent back with the step-up.
  const version = statementVersion(mark.statement);
  // The paid mark names the partner's payment; the failed one never does.
  const refs = mark.what === 'paid' ? { evidenceRef: evidence, partnerRef: PARTNER_REF } : { evidenceRef: evidence };
  return {
    propose: {
      summary:
        what === 'paid'
          ? 'Ask to propose marking a payment paid, once your bank has confirmed in writing that the money left'
          : 'Ask to propose marking a payment failed, once your bank has confirmed in writing it never accepted it',
      params: PAYMENT_ID,
      body: z.strictObject({ ...refs, confirmed }).describe('The references, and the consequence confirmed.'),
      response: {
        202: stepUpAsked(mark.names.asked, `Proposing a payment be marked ${what}, waiting for you to sign in again.`),
      },
    },
    proposeConfirm: {
      summary: `Propose marking a payment ${what}, once signed in again for it: a second admin must confirm it`,
      params: PAYMENT_ID,
      body: z
        .strictObject({ ...refs, confirmed, stepUpChallengeId: STEP_UP_SIGNED_IN, statementVersion: version })
        .describe(
          'The same references and confirmation as the ask, the step-up signed in again for, and the words’ version.',
        ),
      response: { 201: PROPOSAL.describe('The proposal, OPEN; the payment stays as it was.') },
    },
    approve: {
      summary: `Ask to confirm another admin’s proposal to mark a payment ${what}`,
      params: PAYMENT_ID,
      body: z.strictObject({ confirmed }).describe('The consequence confirmed.'),
      response: {
        202: stepUpAskedWith(
          mark.names.approveAsked,
          `Confirming a proposal to mark a payment ${what}, waiting for you to sign in again; the proposal you confirm.`,
          { proposal: PROPOSAL },
        ),
      },
    },
    approveConfirm: {
      summary: `Mark a payment ${what}, confirming another admin’s proposal, once signed in again for it`,
      params: PAYMENT_ID,
      body: z
        .strictObject({ confirmed, stepUpChallengeId: STEP_UP_SIGNED_IN, statementVersion: version })
        .describe('The same confirmation as the ask, the step-up signed in again for, and the words’ version.'),
      response: {
        200: z
          .object({
            id: z.uuid().describe('The payment.'),
            status: z.literal(mark.status).describe(mark.markedMeans),
          })
          .register(API_SCHEMAS, { id: mark.names.marked, description: `The payment, marked ${what}.` }),
      },
    },
    withdraw: {
      summary: `Ask to withdraw the proposal to mark a payment ${what}`,
      params: PAYMENT_ID,
      body: NOTHING,
      response: {
        202: stepUpAsked(mark.names.withdrawAsked, 'Withdrawing a proposal, waiting for you to sign in again.'),
      },
    },
    withdrawConfirm: {
      summary: `Withdraw the proposal to mark a payment ${what}, once signed in again for it`,
      params: PAYMENT_ID,
      body: STEP_UP_CONFIRM,
      response: { 200: PROPOSAL.describe('The proposal, WITHDRAWN; the payment stays as it was.') },
    },
  };
}

const PAYMENT_LISTED = z
  .object({
    id: z.uuid().describe('The payment, by its ID, as its emails and the audit log name it.'),
    spendRequestId: z.uuid().describe('The spend request it pays.'),
    status: z
      .enum(TRANSACTION.states)
      .describe(
        'Where it stands: SUBMISSION_PENDING, SUBMITTED or PROCESSING while under way; SUCCEEDED (paid), FAILED, CANCELLED or REVERSED; UNKNOWN while its outcome can’t be known: follow it up with your bank.',
      ),
    amountMinor: z.number().describe('Whole minor units.'),
    currency: z.string(),
    supplier: z
      .object({ id: z.uuid(), name: z.string() })
      .describe('The supplier paid: its ID, and the name its details carried when the payment was handed off.'),
    bankReference: z.string().describe('The payment reference the bank received with it.'),
    partnerReference: z
      .string()
      .nullable()
      .describe('The payment partner’s reference for it, or null until the partner has given one.'),
    bankStatus: z
      .string()
      .nullable()
      .describe('The payment partner’s own word for where it stands, as it gave it, or null until it has spoken.'),
    rejectCode: z.string().nullable().describe('The reject code the partner gave, as it gave it, or null.'),
    block: z
      .enum(PAYMENT_BLOCKS)
      .nullable()
      .describe(
        'What the bank refused it for, by the payment partner’s reading of its reject code: the business’s account (`payer_blocked`), the supplier’s (`payee_blocked`), a compliance check (`regulatory_block`), a block whose side it doesn’t say (`unknown_block`); null for none.',
      ),
    createdAt: z.iso.datetime().describe('When it was handed off.'),
    changedAt: z.iso.datetime().describe('When it last moved, as its signed record says.'),
    contradicted: z
      .boolean()
      .describe(
        'Settled, and the bank went back on it (paid, then rejected; or failed, then paid or under way): Agent X said so to your admins when it first did, leaves the payment as it is, and its latest word still says otherwise; take it up with your bank. False again once the bank agrees.',
      ),
  })
  .register(API_SCHEMAS, { id: 'PaymentListed', description: 'A payment, as the team sees it in a list.' });

const TIMELINE_ENTRY = z
  .object({
    at: z.iso.datetime().describe('When, as the audit log seals it.'),
    what: z
      .string()
      .describe('What happened, as the audit log names it: `transaction.succeed`, `payment.contradicted`.'),
    status: z
      .enum(TRANSACTION.states)
      .nullable()
      .describe('The status the payment moved to, for its own moves; null for any other event.'),
    by: z
      .object({ type: z.enum(['user', 'agent', 'system']), id: z.string() })
      .describe('Who: a person by their user ID, an AI agent by its ID, or Agent X itself by its process’s name.'),
    via: z.string().nullable().describe('How it came, where the event says (`bank_check`, `admin`); else null.'),
    evidenceRef: z
      .string()
      .nullable()
      .describe(
        'The evidence it rests on, where the event names it: the bank’s reference an admin gave, or the bank’s status.',
      ),
    caseRef: z
      .string()
      .nullable()
      .describe('The payment partner’s case reference an admin added at this step; else null.'),
    bankStatus: z
      .string()
      .nullable()
      .describe('The bank’s own word for the payment at this step, as it gave it (`Pending`, `Rejected`); else null.'),
    rejectCode: z
      .string()
      .nullable()
      .describe('The bank’s reject code at this step, as it gave it (`AANI.AC04`); else null.'),
  })
  .describe('One event of the payment’s history.');

const PAYMENT_DETAILS = PAYMENT_LISTED.extend({
  markFailed: z
    .object({
      markableFrom: z.iso
        .datetime()
        .describe('After this an admin may propose marking it failed or paid, once their bank confirms it in writing.'),
      openProposal: PROPOSAL.nullable().describe(
        'The proposal waiting for a second admin, to mark it failed or paid (one at most), or null.',
      ),
    })
    .nullable()
    .describe('For an UNKNOWN payment: where marking it failed or paid stands. Null for any other.'),
  caseRefs: z
    .array(z.string())
    .describe('The payment partner’s case references for a refund or dispute, oldest first, as admins added them.'),
  remittanceHeld: z
    .boolean()
    .describe(
      'Two admins marked it paid, and its supplier hasn’t been emailed yet: Agent X waits for the bank’s own records to agree. False for any other payment, and once the email is queued.',
    ),
  timeline: z
    .array(TIMELINE_ENTRY)
    .describe(`Its history, oldest first: its newest events, at most ${String(TIMELINE_MOST)}.`),
  earlier: z.boolean().describe('Whether older events were left out of `timeline`.'),
}).register(API_SCHEMAS, { id: 'PaymentDetails', description: 'A payment in full, as the team sees it.' });

const PAYMENTS_PAGE = z.object({ payments: z.array(PAYMENT_LISTED), next: NEXT, unchecked: UNCHECKED });

const GROUPS = Object.keys(PAYMENT_GROUPS) as [PaymentGroup, ...PaymentGroup[]];

const LIST_SCHEMA = {
  summary: "The organisation's payments, newest first",
  querystring: pageQuery(MOST_PAYMENTS_A_PAGE).extend({
    status: z
      .enum(GROUPS)
      .optional()
      .describe(
        'Only one group: pending (SUBMISSION_PENDING, SUBMITTED, PROCESSING), paid (SUCCEEDED), failed, cancelled, unknown or reversed. Every payment when left out.',
      ),
  }),
  response: { 200: PAYMENTS_PAGE },
};

const EXCEPTIONS_SCHEMA = {
  summary:
    'The payments to follow up with your bank, newest first: every UNKNOWN one, and every settled one the bank now contradicts',
  querystring: pageQuery(MOST_PAYMENTS_A_PAGE),
  response: { 200: PAYMENTS_PAGE },
};

const SHOW_SCHEMA = {
  summary: 'One payment in full, with its history',
  params: PAYMENT_ID,
  response: { 200: PAYMENT_DETAILS },
};

/** A payment as a list shows it to the team: never its payee's reference or its consent. */
const listed = ({ payment, supplierId, supplierName, block = null }: PaymentShown) => ({
  id: payment.transaction.id,
  spendRequestId: payment.spendRequestId,
  status: payment.transaction.status,
  amountMinor: Number(payment.amount.minor),
  currency: payment.amount.currency,
  supplier: { id: supplierId, name: supplierName },
  bankReference: payment.paymentReference,
  partnerReference: payment.transaction.paymentInstructionRef,
  bankStatus: payment.transaction.providerStatus,
  rejectCode: payment.transaction.rejectCode,
  block,
  createdAt: payment.transaction.createdAt.toISOString(),
  changedAt: payment.changedAt.toISOString(),
  contradicted: payment.contradicted,
});

/** A payment in full: as listed, with where marking it failed stands and its history. */
const detailed = ({
  shown: one,
  markFailed,
  caseRefs,
  remittanceHeld,
  timeline,
  earlier,
}: Extract<PaymentFound, { outcome: 'found' }>) => ({
  ...listed(one),
  markFailed:
    markFailed === null
      ? null
      : {
          markableFrom: markFailed.markableFrom.toISOString(),
          openProposal: markFailed.openProposal === null ? null : shown(markFailed.openProposal),
        },
  caseRefs: [...caseRefs],
  remittanceHeld,
  timeline: timeline.map((entry) => ({ ...entry, at: entry.at.toISOString() })),
  earlier,
});

export function registerPayments(
  app: FastifyInstance,
  {
    marks,
    reads,
    cases,
    paidMarks,
  }: {
    marks: PaymentMarks | undefined;
    reads: PaymentReads | undefined;
    cases?: PaymentCaseReferences | undefined;
    /** LP11: the same steps, to mark a payment paid. */
    paidMarks?: PaymentMarks | undefined;
  },
): void {
  const routes = app.withTypeProvider<ZodTypeProvider>();
  const access = [...MARKING_ROLES];
  const members = { access: [...EVERY_MEMBER] };

  /** A page of payments, all, one group's or the exceptions, as both lists answer it. */
  const pageOf = async (
    request: FastifyRequest,
    reply: FastifyReply,
    { after, limit }: { readonly after?: string | undefined; readonly limit?: number | undefined },
    which: PaymentGroup | 'all' | 'exceptions',
  ) => {
    const { orgId } = memberInSessionOf(request);
    const page = { after: after ?? null, limit: limit ?? MOST_PAYMENTS_A_PAGE };
    const found = await need(reads).list(orgId, page, which, request.id);
    if (found.outcome === 'refused') return answerRefusal(found, request, reply);
    return { payments: found.payments.map(listed), next: found.next, unchecked: [...found.unchecked] };
  };

  routes.get('/v1/payments', { schema: LIST_SCHEMA, config: members }, (request, reply) =>
    pageOf(request, reply, request.query, request.query.status ?? 'all'),
  );

  // Its own route, before `/v1/payments/:id`: the exception list (BR-17).
  routes.get('/v1/payments/exceptions', { schema: EXCEPTIONS_SCHEMA, config: members }, (request, reply) =>
    pageOf(request, reply, request.query, 'exceptions'),
  );

  routes.get('/v1/payments/:id', { schema: SHOW_SCHEMA, config: members }, async (request, reply) => {
    const { orgId } = memberInSessionOf(request);
    const found = await need(reads).show(orgId, request.params.id, request.id);
    if (found.outcome === 'refused') return answerRefusal(found, request, reply);
    return detailed(found);
  });

  routes.post(
    '/v1/payments/:id/case-reference',
    {
      schema: CASE_REFERENCE_SCHEMA,
      bodyLimit: MARK_BODY_LIMIT,
      config: { access, operation: CASE_REFERENCE_OPERATION },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const added = await need(cases).add(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.caseRef,
        request.id,
      );
      if (isUnwritten(added)) return answerRefusal(added, request, reply);
      return reply.code(201).send({ paymentId: added.paymentId, caseRef: added.caseRef });
    },
  );

  for (const mark of MARK_ROUTES) registerMark(app, mark, mark.what === 'paid' ? paidMarks : marks);
}

/** One mark's six steps (H10, LP11): each asked, then confirmed with a passkey. */
function registerMark(app: FastifyInstance, mark: MarkRoutes, marks: PaymentMarks | undefined): void {
  const routes = app.withTypeProvider<ZodTypeProvider>();
  const access = [...MARKING_ROLES];
  const schemas = markSchemas(mark);
  const base = `/v1/payments/:id/${mark.path}`;
  const { operations } = mark;
  const statements = confirmedWith(mark.statement);
  /** The references a step sends, as its body named them: the partner's on a paid mark's alone (its schema's). */
  const refsOf = (body: { readonly evidenceRef: string; readonly partnerRef?: unknown }) =>
    typeof body.partnerRef === 'string'
      ? { evidenceRef: body.evidenceRef, partnerRef: body.partnerRef }
      : { evidenceRef: body.evidenceRef };

  routes.post(
    base,
    { schema: schemas.propose, bodyLimit: MARK_BODY_LIMIT, config: { access, operation: operations.propose } },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const asked = await need(marks).propose(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        refsOf(request.body),
        request.id,
      );
      return answerAsked(asked, request, reply);
    },
  );

  routes.post(
    `${base}/confirm`,
    {
      schema: schemas.proposeConfirm,
      bodyLimit: MARK_BODY_LIMIT,
      config: { access, operation: operations.proposeConfirm, statements },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const proposed = await need(marks).confirmProposal(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        { ...refsOf(request.body), stepUpChallengeId: request.body.stepUpChallengeId },
        request.id,
      );
      if (isUnwritten(proposed)) return answerRefusal(proposed, request, reply);
      return reply.code(201).send(shown(proposed.proposal));
    },
  );

  routes.post(
    `${base}/approve`,
    { schema: schemas.approve, bodyLimit: MARK_BODY_LIMIT, config: { access, operation: operations.approve } },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const asked = await need(marks).approve(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.id,
      );
      if (isUnwritten(asked)) return answerRefusal(asked, request, reply);
      return reply.code(202).send({ stepUpChallengeId: asked.stepUpChallengeId, proposal: shown(asked.proposal) });
    },
  );

  routes.post(
    `${base}/approve/confirm`,
    {
      schema: schemas.approveConfirm,
      bodyLimit: MARK_BODY_LIMIT,
      config: { access, operation: operations.approveConfirm, statements },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const marked = await need(marks).confirmApproval(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.stepUpChallengeId,
        request.id,
      );
      if (isUnwritten(marked)) return answerRefusal(marked, request, reply);
      return reply.code(200).send({ id: marked.paymentId, status: mark.status });
    },
  );

  routes.post(
    `${base}/withdraw`,
    { schema: schemas.withdraw, bodyLimit: NOTHING_BODY_LIMIT, config: { access, operation: operations.withdraw } },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const asked = await need(marks).withdraw(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.id,
      );
      return answerAsked(asked, request, reply);
    },
  );

  routes.post(
    `${base}/withdraw/confirm`,
    {
      schema: schemas.withdrawConfirm,
      bodyLimit: CHALLENGE_BODY_LIMIT,
      config: { access, operation: operations.withdrawConfirm },
    },
    async (request, reply) => {
      const member = memberInSessionOf(request);
      const withdrawn = await need(marks).confirmWithdrawal(
        member,
        idempotentRequest(request, member.orgId),
        request.params.id,
        request.body.stepUpChallengeId,
        request.id,
      );
      if (isUnwritten(withdrawn)) return answerRefusal(withdrawn, request, reply);
      return reply.code(200).send(shown(withdrawn.proposal));
    },
  );
}
