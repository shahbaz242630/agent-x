// The API's HTTP server (ADR-001: Fastify), with the protections every route
// gets. Each request, in order:
// 1. gets its correlation ID (from the caller if it's a UUID) and the security
//    headers; on the login service's public host, a plain 404 and nothing more
//    (login-host.ts, SA1)
// 2. is counted against its client address's rate limit (ADR-011 §4); a
//    refusal is noted as a security event (B2-5b)
// 3. is refused if it can change something but didn't come from our own origin
//    (SEC-WEB-01), unless it is an agent's, with its key (C2-1), or the
//    partner's, judged by its signature (partner-events.ts, E1b)
// 4. is refused if its route doesn't name its caller (access.ts, BR-04): a
//    signed-in person is found by their session cookie (B2-4b), and on a
//    route naming roles, their membership in the organisation the request
//    names (B4-2a); an agent by its key (C2-1)
// 5. a signed-in person's request is counted against their own rate limit
//    too (B2-5c); a refusal is noted as a security event with the person; an
//    agent's, against the agent's own (C2-2, SEC-AG-06)
// 6. a write is refused without a well-formed Idempotency-Key header
//    (write-operations.ts, B2b-2)
// 7. once answered, a known caller's request is written to the activity log
//    (activity-recorder.ts, decision 26)
// Errors and unknown addresses get a plain body with a reason code (SEC-DATA-04),
// and each request is logged by its route pattern only (ADR-011 §7). Every route
// is checked, answered and documented through its zod schemas, and the API
// serves nothing its OpenAPI document doesn't hold (contract.ts, SEC-WEB-06).
// The console's own files are answered before any of this, by a layer in front
// of Fastify that serves only its build (console-files.ts, 6A1), never on the
// login service's host.
import type {
  AcceptanceConfirmations,
  ContactChanges,
  ContactConfirmations,
  InvitationAcceptance,
  InvitationWrites,
  HoldClearings,
  HoldInvestigations,
  LoginSessions,
  MembershipChanges,
  RemovalRestriction,
  ResetChanges,
  SignIn,
} from '@agentx/core/modules/identity';
import type { FakeBank } from '@agentx/core/modules/providers';
import { type Clock, type IdGenerator, systemClock } from '@agentx/core/shared-kernel';
import type { Config } from '@agentx/platform/config';
import { asAgentTraffic, isLockWaitRunOut } from '@agentx/platform/db';
import { type Logger, withLogContext } from '@agentx/platform/observability';
import Fastify, { type FastifyError, type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';

import { type CheckAgentKey, type FindMembership, registerAccess } from './access.ts';
import { type ActivitySink, registerActivityLog } from './activity-recorder.ts';
import { type ActivityPages, registerActivityPages } from './activity-log.ts';
import { registerSecurityEvents, type SecurityEventPages } from './security-events.ts';
import { type BackgroundExports, registerBackgroundExports } from './activity-background-exports.ts';
import { type DownloadFiles, registerDownloadFiles } from './activity-download-files.ts';
import { type ActivityLogExports, registerActivityLogExports } from './activity-log-exports.ts';
import { type AuditLog, registerAuditLog } from './audit-log.ts';
import { type AuditLogExports, registerAuditLogExports } from './audit-log-exports.ts';
import type { PlaceOf } from './client-clues.ts';
import { answerClientError } from './client-errors.ts';
import { type ConsoleFiles, putConsoleInFront } from './console-files.ts';
import { BODY_LIMIT_BYTES, NOT_FOUND_CHECKS, registerContract } from './contract.ts';
import { CORRELATION_HEADER, correlationIdFrom } from './correlation.ts';
import { BUSY_RETRY_SECONDS, type LogFailure, responseFor, sendErrorBody, troubleOf } from './errors.ts';
import { frameworkLogger } from './framework-logger.ts';
import { type HealthCheck, registerHealth } from './health.ts';
import { loginHostCheck } from './login-host.ts';
import { MCP_PATH } from './mcp-protocols.ts';
import { registerMcp } from './mcp.ts';
import type { ConnectionConsents } from './connection-consents.ts';
import type { OauthAuthorizing } from './oauth-authorizing.ts';
import type { OauthDevice } from './oauth-device.ts';
import type { OauthGrants } from './oauth-grants.ts';
import { registerOauthRequests } from './oauth-requests.ts';
import { registerOauth, registerOauthForms, registerOauthSwitch } from './oauth-routes.ts';
import { capabilitiesOf, FORM_TYPE, formFields, oauthUnreadable } from './oauth-wire.ts';
import { recordTwins } from './mcp-twins.ts';
import { type MachineIds, registerMachineIds } from './machine-ids.ts';
import { putAddPasskeyPageInFront } from './add-passkey-page.ts';
import { type PasskeyAdditionRoutes, registerPasskeyAdditions } from './passkey-additions.ts';
import { isAgentsRequest, isForeignWrite } from './origin-check.ts';
import {
  createAgentCounter,
  createCounter,
  createOrganisationCounter,
  createPersonCounter,
  proxyTrust,
  RATE_LIMIT_HEADERS,
  registerRateLimit,
  shareOfCopies,
} from './rate-limit.ts';
import type { LogSample } from './log-sample.ts';
import { createRequestLines, registerRequestMinutes, REQUEST_FAILED, RequestLog } from './request-log.ts';
import { SECURITY_HEADERS } from './security-headers.ts';
import { NO_SECURITY_EVENTS, type SecurityEventSink } from './security-recorder.ts';
import type { PlatformGrowthBrake } from './platform-growth-brake.ts';
import { registerSignIn } from './sign-in.ts';
import { registerIntegrityHold } from './integrity-hold.ts';
import { registerInvitations } from './invitations.ts';
import type { MandateAcceptance } from './mandate-acceptance.ts';
import type { MandateMoves } from './mandate-moves.ts';
import type { MandateRegistry } from './mandate-registry.ts';
import { registerMandates } from './mandates.ts';
import { registerPolicies } from './policies.ts';
import type { PolicyChanges } from './policy-changes.ts';
import type { AgentChanges } from './agent-changes.ts';
import type { AgentKeyChanges } from './agent-key-changes.ts';
import type { ConnectionChanges } from './connection-changes.ts';
import { registerConnections } from './connections.ts';
import type { AgentRegistrations } from './agent-registering.ts';
import type { AgentMandates } from './agent-mandate.ts';
import { registerAgentSelf } from './agent-self.ts';
import type { PolicySimulations } from './policy-simulations.ts';
import type { SpendRequestDecisions } from './spend-request-decisions.ts';
import type { SpendRequestCancels } from './spend-request-cancels.ts';
import type { SpendRequestReads } from './spend-request-reads.ts';
import type { SpendRequestRejects } from './spend-request-rejects.ts';
import type { SpendRequestApprovals } from './spend-request-approvals.ts';
import { registerSpendRequests } from './spend-requests.ts';
import { registerSpendRequestEvidence, type SpendRequestEvidence } from './spend-request-evidence.ts';
import { registerAgents } from './agents.ts';
import type { FundingSourceChanges } from './funding-source-changes.ts';
import type { FundingSourceLinks } from './funding-source-links.ts';
import type { FundingSourceReads } from './funding-source-reads.ts';
import type { FundingSourceRenewals } from './funding-source-renewals.ts';
import { registerFundingSourceRenewals } from './funding-source-renewal-routes.ts';
import { registerFakeBank } from './fake-bank.ts';
import { type PartnerEventIntake, registerPartnerEvents } from './partner-events.ts';
import type { PaymentCaseReferences } from './payment-case-references.ts';
import type { PaymentMarks } from './payment-marks.ts';
import type { PaymentReads } from './payment-reads.ts';
import { registerPayments } from './payments.ts';
import { registerFundingSources } from './funding-sources.ts';
import type { OrganizationChanges } from './organization-changes.ts';
import { registerOrganization } from './organization.ts';
import type { TradeLicences } from './trade-licences.ts';
import type { SupplierChanges } from './supplier-changes.ts';
import type { SupplierDetailsChanges } from './supplier-details.ts';
import type { SupplierRemittance } from './supplier-remittance.ts';
import type { SupplierPayeeChanges } from './supplier-payee-changes.ts';
import type { SupplierVerifications } from './supplier-verifications.ts';
import type { SupplierPayees } from './supplier-payees.ts';
import type { SupplierRegistry } from './supplier-registry.ts';
import { registerSuppliers } from './suppliers.ts';
import { registerFactorResets } from './factor-resets.ts';
import { type ListContacts, registerRegisteredContacts } from './registered-contacts.ts';
import { registerMemberChanges } from './member-changes.ts';
import { type ListMembers, registerMembers } from './members.ts';
import { type MyActivity, registerMyActivity } from './my-activity.ts';
import { type ListMyOrganizations, registerMyOrganizations } from './my-organizations.ts';
import { registerStatements } from './statements.ts';
import { registerBrowserErrors } from './browser-errors.ts';
import { registerIdempotencyKeys } from './write-operations.ts';

export interface ServerOptions {
  readonly config: Pick<Config, 'http' | 'log'>;
  readonly logger: Logger;
  readonly ids: IdGenerator;
  readonly healthChecks: readonly HealthCheck[];
  /** Zitadel's machine IDs, on the API's internal host alone (machine-ids.ts, SA3e); 404 to every ask when not given. */
  readonly machineIds?: MachineIds | undefined;
  /** Which requests' lines of success are kept (log-sample.ts); all when not given. */
  readonly logSample?: LogSample | undefined;
  /** The console's sign-in (sign-in.ts), and how long its sessions may live; off when not given. */
  readonly signIn?:
    | {
        readonly service: SignIn;
        readonly sessionSeconds: number;
        /** Where a sign-out ends the person's sessions at the login service; nowhere when not given. */
        readonly loginSessions?: LoginSessions | undefined;
        /** The platform chain's growth brake (R2-4); never on when not given. */
        readonly growthBrake?: Pick<PlatformGrowthBrake, 'engaged'> | undefined;
      }
    | undefined;
  /** Where each known caller's request is written once answered (activity-recorder.ts, decision 26); nowhere when not given. */
  readonly activity?: ActivitySink | undefined;
  /** The place an activity row's client address is registered to (client-clues.ts, L4); none when not given. */
  readonly placeOf?: PlaceOf | undefined;
  /** Where failed sign-ins and rate-limit hits are noted (security-recorder.ts); nowhere when not given. */
  readonly securityEvents?: SecurityEventSink | undefined;
  /** Reads a person's membership of an organisation (access.ts); without it, no one holds a role. */
  readonly findMembership?: FindMembership | undefined;
  /** Reads until when a person, a second factor of theirs removed, has no admin's or approver's powers (access.ts); without it, no one has them. */
  readonly restrictedUntil?: RemovalRestriction | undefined;
  /** Checks an agent's key (access.ts); without it, no agent is let in. */
  readonly checkAgentKey?: CheckAgentKey | undefined;
  /** Reads an organisation's members (members.ts); without it, no one reaches the list, as no one holds a role. */
  readonly listMembers?: ListMembers | undefined;
  /** Inviting members (the identity module's inviting.ts); without it, no one reaches the invitation routes, as no one holds a role. */
  readonly invitationWrites?: InvitationWrites | undefined;
  /** Accepting invitations (the identity module's accepting.ts); without it, the route answers no one. */
  readonly invitationAcceptance?: InvitationAcceptance | undefined;
  /** Confirming or declining who accepted (the identity module's confirming.ts); without it, no one reaches those routes. */
  readonly acceptanceConfirmations?: AcceptanceConfirmations | undefined;
  /** Changing a member's role or deactivating them (the identity module's membership-changes.ts); without it, no one reaches those routes. */
  readonly membershipChanges?: MembershipChanges | undefined;
  /** Showing and investigating the integrity hold (the identity module's hold-investigations.ts); without it, no one reaches those routes. */
  readonly holdInvestigations?: HoldInvestigations | undefined;
  /** Reading the organisation's audit log (audit-log.ts, E10); without it, no one reaches the route. */
  readonly auditLog?: AuditLog | undefined;
  /** Downloading the organisation's audit log (audit-log-exports.ts, E10b); without it, no one reaches the route. */
  readonly auditLogExports?: AuditLogExports | undefined;
  /** Reading the organisation's activity log (activity-log.ts, L5); without it, no one reaches the route. */
  readonly activityPages?: ActivityPages | undefined;
  /** Reading the organisation's security events (security-events.ts, 6E1b); without it, no one reaches the route. */
  readonly securityEventPages?: SecurityEventPages | undefined;
  /** Downloading the organisation's activity log (activity-log-exports.ts, L5); without it, no one reaches the route. */
  readonly activityLogExports?: ActivityLogExports | undefined;
  /** A person's own activity log, read and downloaded (my-activity.ts, 6E1a); without it, no one reaches the routes. */
  readonly myActivity?: MyActivity | undefined;
  /** The activity log's background downloads (activity-background-exports.ts, L5c); without them, the routes answer NOT_FOUND. */
  readonly backgroundExports?: BackgroundExports | undefined;
  /** Downloading a background download's files (activity-download-files.ts, L5c); without it, the routes answer NOT_FOUND. */
  readonly downloadFiles?: DownloadFiles | undefined;
  /** Clearing the integrity hold (the identity module's hold-clearing.ts); without it, no one reaches those routes. */
  readonly holdClearings?: HoldClearings | undefined;
  /** Reads an organisation's registered contacts (registered-contacts.ts); without it, no one reaches the list. */
  readonly listContacts?: ListContacts | undefined;
  /** Adding and removing registered contacts (the identity module's contact-changes.ts); without it, no one reaches those routes. */
  readonly contactChanges?: ContactChanges | undefined;
  /** Resets of a member's lost second factor (the identity module's reset-changes.ts); without it, no one reaches those routes. */
  readonly resetChanges?: ResetChanges | undefined;
  /** A registered contact confirming a reset by its link (contact-confirmations.ts); without it, the route answers 404. */
  readonly contactConfirmations?: ContactConfirmations | undefined;
  /** Registering and reading agents (agent-registering.ts); without it, no one reaches those routes. */
  readonly agentRegistrations?: AgentRegistrations | undefined;
  /** Suspending and reactivating agents (agent-changes.ts); without it, no one reaches those routes. */
  readonly agentChanges?: AgentChanges | undefined;
  /** Rotating and revoking agents' keys (agent-key-changes.ts); without it, no one reaches those routes. */
  readonly agentKeyChanges?: AgentKeyChanges | undefined;
  /** Listing and revoking agents' MCP connections (connection-changes.ts, 6E3b); without it, no one reaches those routes. */
  readonly connectionChanges?: ConnectionChanges | undefined;
  /** Linking the organisation's bank account (funding-source-links.ts); without it, no one reaches those routes. */
  readonly fundingSourceLinks?: FundingSourceLinks | undefined;
  /** Reading the organisation's funding sources (funding-source-reads.ts); without it, no one reaches those routes. */
  readonly fundingSourceReads?: FundingSourceReads | undefined;
  /** Changing a funding source (funding-source-changes.ts); without it, no one reaches those routes. */
  readonly fundingSourceChanges?: FundingSourceChanges | undefined;
  /** A new list of suppliers for a source's bank consent (Phase 5 5B3b). */
  readonly fundingSourceRenewals?: FundingSourceRenewals | undefined;
  /** Drafting and reading mandates (mandate-registry.ts); without it, no one reaches those routes. */
  readonly mandateRegistry?: MandateRegistry | undefined;
  /** Accepting a mandate's draft (mandate-acceptance.ts); without it, no one reaches those routes. */
  readonly mandateAcceptance?: MandateAcceptance | undefined;
  /** Suspending, resuming and revoking mandates (mandate-moves.ts); without it, no one reaches those routes. */
  readonly mandateMoves?: MandateMoves | undefined;
  readonly policyChanges?: PolicyChanges | undefined;
  /** The policy simulator (policy-simulations.ts); without it, no one reaches that route. */
  readonly policySimulations?: PolicySimulations | undefined;
  /** An agent's own mandate and the sources it names (agent-mandate.ts); without it, no agent reaches those routes. */
  readonly agentMandates?: AgentMandates | undefined;
  /** Deciding an agent's spend requests (spend-request-decisions.ts); without it, no agent reaches that route. */
  readonly spendRequestDecisions?: SpendRequestDecisions | undefined;
  /** Cancelling spend requests before hand-off (spend-request-cancels.ts); without it, no one reaches those routes. */
  readonly spendRequestCancels?: SpendRequestCancels | undefined;
  /** The team's reads of spend requests and approvals (spend-request-reads.ts); without it, no one reaches those routes. */
  readonly spendRequestReads?: SpendRequestReads | undefined;
  /** Rejecting spend requests waiting for approval (spend-request-rejects.ts); without it, no one reaches those routes. */
  readonly spendRequestRejects?: SpendRequestRejects | undefined;
  /** Approving spend requests waiting for approval (spend-request-approvals.ts); without it, no one reaches those routes. */
  readonly spendRequestApprovals?: SpendRequestApprovals | undefined;
  /** Reading and downloading a spend request's evidence (spend-request-evidence.ts, BR-16); without it, no one reaches those routes. */
  readonly spendRequestEvidence?: SpendRequestEvidence | undefined;
  /** An admin marking an UNKNOWN payment failed (payment-marks.ts, decision 38); without it, no one reaches those routes. */
  readonly paymentMarks?: PaymentMarks | undefined;
  /** Two admins marking an UNKNOWN payment paid (payment-marks.ts, LP11); without it, no one reaches those routes. */
  readonly paidMarks?: PaymentMarks | undefined;
  /** The team's reads of payments and their exceptions (payment-reads.ts); without it, no one reaches those routes. */
  readonly paymentReads?: PaymentReads | undefined;
  /** An admin adding the payment partner's case reference to a payment (payment-case-references.ts, LP9); without it, no one reaches that route. */
  readonly paymentCaseReferences?: PaymentCaseReferences | undefined;
  /** Adding and reading suppliers (supplier-registry.ts); without it, no one reaches those routes. */
  readonly supplierRegistry?: SupplierRegistry | undefined;
  /** Suspending and reactivating suppliers (supplier-changes.ts); without it, no one reaches those routes. */
  readonly supplierChanges?: SupplierChanges | undefined;
  /** Freezing and unfreezing the organisation (organization-changes.ts); without it, no one reaches those routes. */
  readonly organizationChanges?: OrganizationChanges | undefined;
  /** Setting the organisation's trade licence number (trade-licences.ts, 5B3c); without it, no one reaches those routes. */
  readonly tradeLicences?: TradeLicences | undefined;
  /** Registering suppliers' bank details with the partner (supplier-payees.ts); without it, no one reaches those routes. */
  readonly supplierPayees?: SupplierPayees | undefined;
  /** Confirming or withdrawing a supplier's payee change waiting (supplier-payee-changes.ts); without it, no one reaches those routes. */
  readonly supplierPayeeChanges?: SupplierPayeeChanges | undefined;
  /** Changing suppliers' details (supplier-details.ts); without it, no one reaches those routes. */
  readonly supplierDetailsChanges?: SupplierDetailsChanges | undefined;
  /** Setting whether suppliers are emailed when they are paid (supplier-remittance.ts); without it, no one reaches that route. */
  readonly supplierRemittance?: SupplierRemittance | undefined;
  /** Verifying suppliers (supplier-verifications.ts); without it, no one reaches those routes. */
  readonly supplierVerifications?: SupplierVerifications | undefined;
  /** The fake partner's bank, where the partner is the fake (fake-bank.ts); without it, those routes answer 404. */
  readonly fakeBank?: FakeBank | undefined;
  /** Taking in the partner's messages (partner-events.ts, E1b); without it, that route answers 404. */
  readonly partnerEvents?: PartnerEventIntake | undefined;
  /** A signed-in person's own organisations (my-organizations.ts); without it, that route answers 404. */
  readonly myOrganizations?: ListMyOrganizations | undefined;
  /** The console's build (console-files.ts), served in front of Fastify; without it, the API alone. */
  readonly consoleFiles?: ConsoleFiles | undefined;
  /** The login service's public origin, the OIDC issuer: a request naming its host gets a 404 (login-host.ts); none when not given. */
  readonly loginOrigin?: string | undefined;
  /** SA6: passkeys added inside Agent X, and the add-a-passkey page's own host; off (404 to all) when not given. */
  readonly passkeyAdditions?: PasskeyAdditionRoutes | undefined;
  /**
   * Agent X's own OAuth server for MCP connections (6E3a, ADR-016): its use cases, which answer only while
   * AGENTX_MCP_OAUTH is on; without them, its routes answer 404.
   */
  readonly oauth?:
    | {
        readonly authorizing: OauthAuthorizing;
        readonly grants: OauthGrants;
        readonly consents: ConnectionConsents;
        /** A device's codes and the console's lookup of them (6E3c, RFC 8628). */
        readonly device: OauthDevice;
        readonly clock: Clock;
      }
    | undefined;
}

/** How long a client may take to send a whole request (Fastify's advice where no proxy guards the server). */
const REQUEST_TIMEOUT_MS = 30_000;

/**
 * The headers an error response keeps. Anything else a route set is removed:
 * a header value Node refuses would otherwise make the error response fail too,
 * and Fastify's fallback answer shows the error's message. `connection` stays:
 * while the server stops, Fastify sets `close` on it, and without it the
 * connection would stay open and hold the stop up.
 */
const ERROR_HEADERS: ReadonlySet<string> = new Set([
  ...Object.keys(SECURITY_HEADERS),
  CORRELATION_HEADER,
  ...RATE_LIMIT_HEADERS,
  'connection',
]);

export async function buildServer(options: ServerOptions): Promise<FastifyInstance> {
  const { config, logger, ids } = options;
  const requestLines = createRequestLines(logger, options.logSample);
  // SEC-AV-07: only the listed proxies' X-Forwarded-For is believed, for `request.ip` and the
  // rate limit alike. Fastify 5.12 turned off hop counts, which a client reaching the server
  // directly could fake.
  const trust = proxyTrust(config.http.trustedProxies);
  const securityEvents = options.securityEvents ?? NO_SECURITY_EVENTS;
  // This copy's share of the address's limit, as registered below (registerRateLimit).
  const addressShare = shareOfCopies(config.http.rateLimitPerMinute, config.http.webCopies);
  const countRequest = createCounter(trust, addressShare, (ip, reason) => {
    securityEvents.note({ kind: 'rate_limited', reason, ip });
  });

  /** A failure's lines, once its answer is decided: the error path's own, and an MCP tool's whose twin failed. */
  const logFailure: LogFailure = (error, { correlationId, status, operation, orgId }) => {
    if (status === 500) logger.child({ correlationId }).error(REQUEST_FAILED, { err: error });
    // The share's own refusal logs itself, naming the organisation; this one's lock is the line to look for. An agent's
    // names its organisation too, so one organisation's stuck rows are told apart from the others' (PL-63, S178);
    // so does a decision in trouble, whose own advice is to look at that organisation's rows (S179).
    const named = { correlationId, ...(orgId === undefined ? {} : { orgId }) };
    if (isLockWaitRunOut(error)) logger.child(named).warn('api.lock_wait_ran_out');
    const trouble = troubleOf(error, operation);
    if (trouble === 'stop') logger.child({ correlationId }).error('api.stop_in_trouble', { err: error });
    if (trouble === 'decision') logger.child(named).warn('api.decision_in_trouble', { err: error });
  };

  /** Sends the error's plain response, then logs a failure on our side with its detail. */
  const sendError = (error: unknown, request: FastifyRequest, reply: FastifyReply): FastifyReply => {
    const { operation } = request.routeOptions.config;
    const { status, code } = responseFor(error, operation);
    for (const name of Object.keys(reply.getHeaders())) {
      if (!ERROR_HEADERS.has(name)) reply.removeHeader(name);
    }
    if (code === 'ORGANISATION_BUSY' || code === 'PLATFORM_BUSY') {
      void reply.header('retry-after', String(BUSY_RETRY_SECONDS));
    }
    // An OAuth endpoint's body it can't read (malformed, or of another type): OAuth's own 400 (oauth-wire.ts).
    if (!oauthUnreadable(request, reply, status)) void sendErrorBody(reply, status, code, request.id);
    // After sending, so a failure to log can't stop the plain answer going out.
    logFailure(error, { correlationId: request.id, status, operation, orgId: request.agent?.orgId });
    return reply;
  };

  /**
   * A malformed address fails in the router, before any hook runs, so this does
   * what the hooks would: the headers, the count, and the line.
   */
  const answerMalformedAddress = async (error: FastifyError, request: FastifyRequest, reply: FastifyReply) => {
    void reply.headers(SECURITY_HEADERS).header(CORRELATION_HEADER, request.id);
    let answer: unknown = error;
    try {
      await countRequest(request, reply);
    } catch (limited) {
      // Over the rate limit: that's the answer, rather than the malformed address.
      answer = limited;
    }
    sendError(answer, request, reply);
    requestLines.completed(request, reply);
  };

  const app = Fastify({
    loggerInstance: frameworkLogger(logger, config.log.level),
    logController: new RequestLog(requestLines),
    genReqId: (request) => correlationIdFrom(request.headers[CORRELATION_HEADER], ids),
    // So `request.ip` is the client's too, for the security events Phase 1 records.
    trustProxy: trust,
    // The most any body may be; every route that takes one sets its own, at most this (contract.ts).
    bodyLimit: BODY_LIMIT_BYTES,
    requestTimeout: REQUEST_TIMEOUT_MS,
    // Requests arriving while the server stops are answered as usual, with our
    // headers, rather than with Fastify's bare 503: with one API replica there's
    // nowhere else for them to go.
    return503OnClosing: false,
    frameworkErrors: (error, request, reply) => {
      void answerMalformedAddress(error, request, reply);
    },
    clientErrorHandler: (error, socket) => {
      answerClientError(error, socket, logger, ids);
    },
  });

  const onLoginHost = loginHostCheck(options.loginOrigin);
  // SA6: the add-a-passkey page's host answers its page's routes alone, never the console or any other route.
  const pageOrigin = options.passkeyAdditions?.origin;
  const onPageHost = loginHostCheck(pageOrigin);
  if (options.consoleFiles !== undefined) {
    putConsoleInFront(
      app.server,
      options.consoleFiles,
      (request) => onLoginHost(request.headers.host) || onPageHost(request.headers.host),
    );
  }
  if (pageOrigin !== undefined) putAddPasskeyPageInFront(app.server, onPageHost);
  // Every line of a request carries its ID, whichever logger writes it (logger.ts); before anything that could write
  // one. Once is enough, a body arriving late included: Fastify's parser goes back into the scope it was entered from
  // (an AsyncResource), which api-sockets.test.ts holds to account on a real socket, an upgrade being what could change it.
  const inRequestScope = (request: FastifyRequest, _reply: FastifyReply, done: () => void): void => {
    withLogContext({ correlationId: request.id }, done);
  };
  app.addHook('onRequest', inRequestScope);
  // Again for the work after the answer (the activity row): when pipelined answers queue on a connection, Node finishes
  // one from inside the one before, so its hooks would run as that other request's. api-sockets.test.ts proves it.
  app.addHook('onResponse', inRequestScope);
  // First, so no route escapes it.
  await registerContract(app);
  // Right after it, so every route is recorded as the contract left it: each MCP tool reads its twin there (6E2).
  const findTwin = recordTwins(app);
  // Each limit is this copy's share of it across every `web` copy (rate-limit.ts).
  const share = (limit: number): number => shareOfCopies(limit, config.http.webCopies);
  await registerRateLimit(app, share(config.http.rateLimitPerMinute), trust);
  registerRequestMinutes(app, requestLines);

  app.addHook('onRequest', async (request, reply) => {
    void reply.headers(SECURITY_HEADERS).header(CORRELATION_HEADER, request.id);
    // The request log writes its line on 'finish'. A request that ends without a
    // complete answer (the client hung up, or a streamed answer failed partway) has
    // no 'finish', only 'close', so it's logged here. (A route that misuses the
    // response: a write after the end reaches the crash handler; a response it
    // destroys with an error is logged here, without the error.)
    let finished = false;
    reply.raw.once('finish', () => {
      finished = true;
    });
    reply.raw.once('close', () => {
      if (!finished) requestLines.aborted(request);
    });
  });
  // Every request is counted, 404s and refusals included, before anything else can refuse it.
  app.addHook('onRequest', countRequest);
  // The login service's public host (SA1): a plain 404, before any other hook or route can answer but the count
  // above (Shannon p6 MISC-01: ahead of it, a flood naming this host went uncounted). The Host as it reached the
  // server, never X-Forwarded-Host, which the client writes.
  app.addHook('onRequest', (request, reply, done) => {
    if (!onLoginHost(request.headers.host)) {
      done();
      return;
    }
    void sendErrorBody(reply, 404, 'NOT_FOUND', request.id);
  });
  // The add-a-passkey page's host (SA6): its page's routes alone; anything else the same plain 404, as above.
  app.addHook('onRequest', (request, reply, done) => {
    if (!onPageHost(request.headers.host) || request.routeOptions.config.addPasskeyPage === true) {
      done();
      return;
    }
    void sendErrorBody(reply, 404, 'NOT_FOUND', request.id);
  });
  // done() only for a request let through, as in access.ts: a refusal the client
  // hangs up on must not go on to the route.
  app.addHook('onRequest', (request, reply, done) => {
    const { access = [], partnerSigned, toolCalls, oauthClient, addPasskeyPage } = request.routeOptions.config;
    // The MCP endpoint checks a browser's origin itself (mcp.ts): a CLI client sends none, and must reach the key's 401.
    // An OAuth client's own endpoints read no cookie, and are called from anywhere (oauth-routes.ts, 6E3a).
    if (
      !isAgentsRequest(request.headers.authorization, access) &&
      partnerSigned !== true &&
      toolCalls !== true &&
      oauthClient !== true &&
      // SA6: the add-a-passkey page's writes come from its own origin alone, never the app's.
      isForeignWrite(
        request.method,
        request.headers.origin,
        addPasskeyPage === true && pageOrigin !== undefined ? pageOrigin : config.http.publicOrigin,
      )
    ) {
      void sendErrorBody(reply, 403, 'ORIGIN_REFUSED', request.id);
      return;
    }
    done();
  });

  const signIn = options.signIn?.service;
  // A security event is tied to an organisation only as the API verified it (6E1b, CO7b): a person's once their
  // membership there was found active for this request, an agent's by its accepted key. Its admins see it.
  const personCounter = createPersonCounter(
    app,
    share(config.http.rateLimitPerUserPerMinute),
    trust,
    (ip, userId, orgId) => {
      securityEvents.note({ kind: 'rate_limited', reason: 'per_user', ip, userId, orgId });
    },
  );
  const agentCounter = createAgentCounter(
    app,
    share(config.http.rateLimitPerAgentPerMinute),
    trust,
    (ip, { agentId, orgId }) => {
      securityEvents.note({ kind: 'rate_limited', reason: 'per_agent', ip, agentId, orgId });
    },
  );
  // The OAuth server's routes, 404s while it is off, before anyone is asked who they are (6E3a).
  const oauthOn = config.http.mcpOauth;
  const capabilities = capabilitiesOf(config.http.publicOrigin);
  registerOauthSwitch(app, oauthOn);
  registerAccess(app, {
    findSession: signIn === undefined ? undefined : (cookie) => signIn.signedIn(cookie),
    findMembership: options.findMembership,
    restrictedUntil: options.restrictedUntil,
    checkKey: options.checkAgentKey,
    // A request refused once its caller is known is counted there; one let through, by the hooks below.
    counters: { person: personCounter, agent: agentCounter },
    resourceMetadata: oauthOn ? capabilities.resourceMetadataUrl : undefined,
  });
  // After the access hook, which finds the person.
  app.addHook('onRequest', personCounter);
  // After the access hook too, which finds the agent.
  app.addHook('onRequest', agentCounter);
  // Once it has, so an agent past its own limit doesn't use its organisation's (PL-63).
  app.addHook(
    'onRequest',
    createOrganisationCounter(
      app,
      share(config.http.rateLimitPerOrganisationPerMinute),
      trust,
      (ip, { agentId, orgId }) => {
        securityEvents.note({ kind: 'rate_limited', reason: 'per_organisation', ip, agentId, orgId });
      },
    ),
  );
  // After the caller is known and counted, before the body is read.
  registerIdempotencyKeys(app);
  registerActivityLog(app, { sink: options.activity, logger, trust, placeOf: options.placeOf });
  // An agent's request counts against its organisation's share of the connections (PL-63), from here to its
  // answer. Here, not earlier: the body's been read, whose stream events would leave the scope behind.
  app.addHook('preHandler', (request, _reply, done) => {
    if (request.agent === null) done();
    else asAgentTraffic(done);
  });

  app.setErrorHandler(sendError);
  app.setNotFoundHandler(NOT_FOUND_CHECKS, (request, reply) => {
    // The MCP endpoint takes POST alone: it opens no stream (GET; HEAD, a client's preflight) and keeps no session to
    // end (DELETE). MCP asks for 405; a client that tried SSE is told to use Streamable HTTP (MCP-Guide §8).
    if (request.url.split('?', 1)[0] === MCP_PATH) {
      return sendErrorBody(reply.header('allow', 'POST'), 405, 'METHOD_NOT_ALLOWED', request.id);
    }
    return sendErrorBody(reply, 404, 'NOT_FOUND', request.id);
  });

  registerHealth(app, options.healthChecks, logger);
  registerMachineIds(app, options.machineIds, logger);
  registerPasskeyAdditions(app, {
    adding: options.passkeyAdditions,
    logger,
    trust,
    copies: config.http.webCopies,
  });
  registerSignIn(app, {
    signIn: options.signIn?.service,
    sessionSeconds: options.signIn?.sessionSeconds ?? 0,
    loginSessions: options.signIn?.loginSessions,
    growthBrake: options.signIn?.growthBrake,
    logger,
    securityEvents,
    trust,
    copies: config.http.webCopies,
  });
  registerMyOrganizations(app, options.myOrganizations);
  registerStatements(app);
  registerBrowserErrors(app, logger, signIn === undefined ? undefined : (cookie) => signIn.holderOf(cookie));
  registerMembers(app, options.listMembers);
  registerMemberChanges(app, options.membershipChanges);
  registerIntegrityHold(app, { investigations: options.holdInvestigations, clearings: options.holdClearings });
  registerAuditLog(app, { log: options.auditLog });
  registerAuditLogExports(app, { exports: options.auditLogExports });
  registerActivityPages(app, { log: options.activityPages });
  registerSecurityEvents(app, { pages: options.securityEventPages });
  registerActivityLogExports(app, { exports: options.activityLogExports });
  registerMyActivity(app, { activity: options.myActivity });
  registerBackgroundExports(app, { downloads: options.backgroundExports });
  registerDownloadFiles(app, { files: options.downloadFiles });
  registerOrganization(app, { changes: options.organizationChanges, tradeLicences: options.tradeLicences });
  registerRegisteredContacts(app, { listContacts: options.listContacts, changes: options.contactChanges });
  registerFactorResets(app, { changes: options.resetChanges, confirmations: options.contactConfirmations });
  registerAgentSelf(app, { mandates: options.agentMandates });
  registerSpendRequests(app, {
    decisions: options.spendRequestDecisions,
    cancels: options.spendRequestCancels,
    reads: options.spendRequestReads,
    rejects: options.spendRequestRejects,
    approvals: options.spendRequestApprovals,
  });
  registerSpendRequestEvidence(app, { evidence: options.spendRequestEvidence });
  registerPayments(app, {
    marks: options.paymentMarks,
    reads: options.paymentReads,
    cases: options.paymentCaseReferences,
    paidMarks: options.paidMarks,
  });
  registerAgents(app, {
    registrations: options.agentRegistrations,
    changes: options.agentChanges,
    keyChanges: options.agentKeyChanges,
  });
  registerConnections(app, { changes: options.connectionChanges });
  registerFundingSources(app, {
    links: options.fundingSourceLinks,
    reads: options.fundingSourceReads,
    changes: options.fundingSourceChanges,
  });
  registerFundingSourceRenewals(app, { renewals: options.fundingSourceRenewals });
  registerSuppliers(app, {
    registry: options.supplierRegistry,
    changes: options.supplierChanges,
    payees: options.supplierPayees,
    payeeChanges: options.supplierPayeeChanges,
    verifications: options.supplierVerifications,
    details: options.supplierDetailsChanges,
    remittance: options.supplierRemittance,
  });
  registerMandates(app, {
    registry: options.mandateRegistry,
    acceptance: options.mandateAcceptance,
    moves: options.mandateMoves,
  });
  registerPolicies(app, { changes: options.policyChanges, simulations: options.policySimulations });
  registerFakeBank(app, { bank: options.fakeBank });
  // The partner's messages read as bytes, in a scope of their own (E1b): the signature is over the body as sent, so it
  // is never parsed first. JSON alone: the text parser Fastify adds by default would let any other body through.
  void app.register((scoped, _options, done) => {
    scoped.removeAllContentTypeParsers();
    scoped.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_request, body, parsed) => {
      parsed(null, body);
    });
    registerPartnerEvents(scoped, options.partnerEvents, logger);
    done();
  });
  registerInvitations(app, {
    writes: options.invitationWrites,
    acceptance: options.invitationAcceptance,
    confirmations: options.acceptanceConfirmations,
    publicOrigin: config.http.publicOrigin,
  });
  registerOauth(app, {
    capabilities,
    authorizing: options.oauth?.authorizing,
    trust,
    copies: config.http.webCopies,
  });
  // OAuth's token and revocation forms, in a scope of their own whose one parser reads a form, field by field (6E3a).
  void app.register((scoped, _options, done) => {
    scoped.removeAllContentTypeParsers();
    scoped.addContentTypeParser(FORM_TYPE, { parseAs: 'string' }, (request, body, parsed) => {
      parsed(null, formFields(request, body));
    });
    registerOauthForms(scoped, {
      grants: options.oauth?.grants,
      device: options.oauth?.device,
      clock: options.oauth?.clock ?? systemClock,
      trust,
      copies: config.http.webCopies,
    });
    done();
  });
  registerOauthRequests(app, { consents: options.oauth?.consents, device: options.oauth?.device, trust });
  // Last: its tools read their twins, every one added by now (mcp.ts, 6E2).
  registerMcp(app, {
    useCases: {
      mandates: options.agentMandates,
      decisions: options.spendRequestDecisions,
      cancels: options.spendRequestCancels,
      reads: options.spendRequestReads,
      registry: options.supplierRegistry,
    },
    findTwin,
    publicOrigin: config.http.publicOrigin,
    logFailure,
    logger,
  });
  return app;
}
