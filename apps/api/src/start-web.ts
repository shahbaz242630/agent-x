// The API's `web` side (one of the roles, 4D2e D): the server and every route's use case, built and listening.
// It runs at `all` beside the jobs and at `web` without them. Nothing here starts a timer.
import { AUTHORITY_TABLES } from '@agentx/core/authority-tables';
import { createAgentKeyCheck, createConnectionTokenCheck } from '@agentx/core/modules/agents';
import {
  createOidcClient,
  createOwnPasskeys,
  createPasskeyAdditions,
  createSignIn,
  createAcceptanceConfirmations,
  createInvitationAcceptance,
  createInvitationWrites,
  createHoldClearings,
  createHoldInvestigations,
  bothLeaving,
  createMembershipChanges,
  createContactChanges,
  createContactConfirmations,
  createResetChanges,
  createRemovalRestriction,
  registeredContactsFor,
  type LoginFlows,
  membershipFor,
  type Sessions,
  type StepUpChallenges,
  type SignIn,
} from '@agentx/core/modules/identity';
import { createActivityLog } from '@agentx/core/modules/activity';
import { paymentHoldsOf } from '@agentx/core/modules/outcomes';
import { nextMachineId } from '@agentx/core/modules/platform-controls';
import { holdingsRecordChecks } from '@agentx/core/modules/spend-requests';
import { systemClock, uuidV7Ids } from '@agentx/core/shared-kernel';
import { type Config, partnerName } from '@agentx/platform/config';
import { type Database, type DatabaseTransaction } from '@agentx/platform/db';
import { type KeyProvider } from '@agentx/platform/keys';
import type { Logger } from '@agentx/platform/observability';
import { createOutboundFetch } from '@agentx/platform/outbound';
import type { FastifyInstance } from 'fastify';

import { createAgentChanges } from './agent-changes.ts';
import { createAgentKeyChanges } from './agent-key-changes.ts';
import { connectionsOfLeaving, createConnectionChanges } from './connection-changes.ts';
import { createConnectionConsents } from './connection-consents.ts';
import { createCredentialCheck } from './credentials.ts';
import { createOauthAuthorizing } from './oauth-authorizing.ts';
import { createOauthCeilings, oauthTableCounts } from './oauth-ceilings.ts';
import { createClientMetadataFetch } from './oauth-client-metadata.ts';
import { createOauthClients } from './oauth-clients.ts';
import { createOauthDevice } from './oauth-device.ts';
import { createOauthGrants } from './oauth-grants.ts';
import { capabilitiesOf } from './oauth-wire.ts';
import { createAgentRegistrations } from './agent-registering.ts';
import { createActivityPages } from './activity-log.ts';
import { createSecurityEventPages } from './security-events.ts';
import { createActivityLogExports } from './activity-log-exports.ts';
import { createAuditLog } from './audit-log.ts';
import { createAuditLogExports } from './audit-log-exports.ts';
import { createSpendRequestEvidence } from './spend-request-evidence.ts';
import { createFundingSourceChanges } from './funding-source-changes.ts';
import { createFundingSourceLinks } from './funding-source-links.ts';
import { createFundingSourceReads } from './funding-source-reads.ts';
import { createFundingSourceRenewals } from './funding-source-renewals.ts';
import { createAgentMandates } from './agent-mandate.ts';
import { createPolicySimulations } from './policy-simulations.ts';
import { createSpendRequestCancels } from './spend-request-cancels.ts';
import { createSpendRequestReads } from './spend-request-reads.ts';
import { createSpendRequestRejects } from './spend-request-rejects.ts';
import { createSpendRequestApprovals } from './spend-request-approvals.ts';
import { createDecisionEntry } from './decision-entry.ts';
import { createDecisionGate, gateLimitsOf } from './decision-gate.ts';
import { createSpendRequestDecisions } from './spend-request-decisions.ts';
import { createMandateAcceptance } from './mandate-acceptance.ts';
import { createMandateMoves } from './mandate-moves.ts';
import { createPolicyChanges } from './policy-changes.ts';
import { createMandateRegistry } from './mandate-registry.ts';
import { createPaymentCaseReferences } from './payment-case-references.ts';
import { createPaymentMarks } from './payment-marks.ts';
import { createPaymentReads } from './payment-reads.ts';
import { createPartnerEventIntake } from './partner-events.ts';
import { activitySinkOf } from './activity-recorder.ts';
import { loadPlaces } from './client-clues.ts';
import { loadConsoleFiles } from './console-files.ts';
import { loginSessionsFrom } from './login-sessions.ts';
import { createMembersList } from './members.ts';
import { createMyActivity } from './my-activity.ts';
import { createMyOrganizations } from './my-organizations.ts';
import { createLogSample } from './log-sample.ts';
import type { PasskeyAdditionRoutes } from './passkey-additions.ts';
import { buildServer } from './server.ts';
import { createOrganizationChanges } from './organization-changes.ts';
import { createTradeLicences } from './trade-licences.ts';
import { createSupplierChanges } from './supplier-changes.ts';
import { createSupplierDetailsChanges } from './supplier-details.ts';
import { createSupplierRemittance } from './supplier-remittance.ts';
import { createSupplierPayeeChanges } from './supplier-payee-changes.ts';
import { createSupplierVerifications } from './supplier-verifications.ts';
import { createSupplierPayees, registrationsOfLeaving } from './supplier-payees.ts';
import { createSupplierRegistry } from './supplier-registry.ts';
import type { ApiTables, Booted, SharedParts } from './boot.ts';
import type { HealthCheck } from './health.ts';

/**
 * The console's sign-in (ADR-003 §5), when the config names a login service;
 * off otherwise (B2-6 switches it on for staging). With it, passkeys added
 * inside Agent X (SA6), where the config names the add-a-passkey page's origin;
 * off otherwise, the default.
 */
function signInFrom(
  config: Config,
  database: Database<ApiTables>,
  flows: LoginFlows,
  sessions: Sessions,
  challenges: StepUpChallenges,
  keys: KeyProvider,
  logger: Logger,
): { readonly signIn: SignIn | undefined; readonly adding: PasskeyAdditionRoutes | undefined } {
  if (config.signIn === undefined) return { signIn: undefined, adding: undefined };
  const { issuer, clientId, clientSecret, internalOrigin } = config.signIn;
  const fetch = createOutboundFetch(config.outbound.allowedOrigins);
  const oidc = createOidcClient({
    settings: {
      issuer,
      clientId,
      clientSecret,
      redirectUri: `${config.http.publicOrigin}/v1/auth/callback`,
      internalOrigin,
    },
    fetch,
    clock: systemClock,
  });
  const additions =
    config.addPasskey === undefined
      ? undefined
      : createPasskeyAdditions({
          database,
          challenges,
          passkeys: createOwnPasskeys({ issuer, internalOrigin, fetch }),
          revoke: oidc.revoke.bind(oidc),
          keys,
          ids: uuidV7Ids,
          clock: systemClock,
          logger,
        });
  const signIn = createSignIn({
    db: database,
    oidc,
    flows,
    sessions,
    challenges,
    ids: uuidV7Ids,
    clock: systemClock,
    keys,
    logger,
    additions,
  });
  return {
    signIn,
    adding:
      additions === undefined || config.addPasskey === undefined
        ? undefined
        : { additions, origin: config.addPasskey.origin },
  };
}

/** Builds the server and listens. Returns nothing, the failure logged and everything closed, when it can't listen. */
export async function startWeb(
  { host, config, keys, logger, database }: Booted,
  {
    flows,
    sessions,
    challenges,
    outbox,
    directory,
    downloads,
    recorder,
    rail,
    providerEvents,
    growthBrake,
  }: SharedParts,
  healthChecks: readonly HealthCheck[],
  /** What must end while the pool is open when it can't listen. */
  whenRefused: () => Promise<void>,
): Promise<FastifyInstance | undefined> {
  const { signIn, adding } = signInFrom(config, database, flows, sessions, challenges, keys, logger);
  // An agent's key, checked before its request goes on (C2-1); on the MCP endpoint, an MCP connection's access token
  // too, while the OAuth server is on (6E3a).
  const keyCheck = createAgentKeyCheck({ database, keys, ids: uuidV7Ids, clock: systemClock, logger });
  // Where clients name themselves by a metadata document (6E3c, AG6): none while the OAuth server is off.
  const metadataOrigins = config.http.oauthClientMetadataOrigins ?? [];
  const capabilities = capabilitiesOf(config.http.publicOrigin);
  const oauthClients = createOauthClients({
    database,
    keys,
    clock: systemClock,
    logger,
    metadata:
      metadataOrigins.length === 0
        ? undefined
        : createClientMetadataFetch({
            fetch: createOutboundFetch(config.outbound.allowedOrigins),
            trusted: metadataOrigins,
          }),
  });
  // One for the code flow and the device flow both, so each table's alarm is counted at most once a minute (S210 final).
  const oauthCeilings = createOauthCeilings({ counts: oauthTableCounts(database), clock: systemClock, logger });
  const checkCredential = createCredentialCheck({
    keys: keyCheck,
    connections: config.http.mcpOauth
      ? createConnectionTokenCheck({ database, keys, ids: uuidV7Ids, clock: systemClock, logger })
      : undefined,
    resource: capabilities.resource,
    logger,
  });
  // One a process, so a request's line and its decision's timers are in or out together.
  const logSample = createLogSample(config.logSuccessSampleOneIn);
  // A failure to build the server is a bug, so it goes to the crash handler (boot.ts).
  const server = await buildServer({
    config,
    logger,
    logSample,
    ids: uuidV7Ids,
    healthChecks,
    // Zitadel's machine IDs, on the API's internal host alone (SA3e).
    machineIds:
      config.http.machineIdsHost === undefined || config.http.machineIdsKey === undefined
        ? undefined
        : { host: config.http.machineIdsHost, key: config.http.machineIdsKey, next: () => nextMachineId(database) },
    signIn:
      signIn === undefined
        ? undefined
        : {
            service: signIn,
            sessionSeconds: config.sessions.absoluteSeconds,
            loginSessions: loginSessionsFrom(config),
            growthBrake,
          },
    securityEvents: recorder,
    activity: activitySinkOf(createActivityLog({ ids: uuidV7Ids }), database),
    placeOf: await loadPlaces(config.environment, logger),
    consoleFiles: await loadConsoleFiles(config.environment, logger),
    // SA1: the login service's public host gets the API's 404 alone, never our console or routes.
    loginOrigin: config.signIn?.issuer,
    passkeyAdditions: adding,
    findMembership: (orgId, userId, correlationId) =>
      membershipFor(
        database,
        { keys, ids: uuidV7Ids, logger: logger.child({ correlationId }), correlationId },
        orgId,
        userId,
      ),
    restrictedUntil: createRemovalRestriction({ database, clock: systemClock }),
    myOrganizations: createMyOrganizations({ database, keys, ids: uuidV7Ids, logger }),
    listMembers: createMembersList({ database, keys, ids: uuidV7Ids, logger, directory }),
    acceptanceConfirmations: createAcceptanceConfirmations({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    invitationAcceptance: createInvitationAcceptance({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      outbox,
      logger,
    }),
    invitationWrites: createInvitationWrites({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      logger,
    }),
    // Removing a member revokes the MCP connections they made (6E3b, decision 7) and ends the payee registrations they
    // left open (AG7, 6F1).
    membershipChanges: createMembershipChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
      leaving: bothLeaving(connectionsOfLeaving(systemClock), registrationsOfLeaving),
    }),
    listContacts: registeredContactsFor.bind(undefined, database, { keys, ids: uuidV7Ids, logger }),
    contactChanges: createContactChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    resetChanges: createResetChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    contactConfirmations: createContactConfirmations({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      outbox,
      logger,
    }),
    holdInvestigations: createHoldInvestigations({ database, keys, ids: uuidV7Ids, logger }),
    auditLog: createAuditLog({ database, keys, ids: uuidV7Ids, logger, directory }),
    auditLogExports: createAuditLogExports({ database, keys, ids: uuidV7Ids, clock: systemClock, logger, directory }),
    activityPages: createActivityPages({ database, keys, ids: uuidV7Ids, logger, directory }),
    securityEventPages: createSecurityEventPages({ database, keys, ids: uuidV7Ids, logger, directory }),
    backgroundExports: downloads.exports,
    downloadFiles: downloads.files,
    activityLogExports: createActivityLogExports({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      logger,
      directory,
    }),
    myActivity: createMyActivity({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    holdClearings: createHoldClearings({
      database,
      keys,
      ids: uuidV7Ids,
      challenges,
      logger,
      authorityTables: AUTHORITY_TABLES,
      // A held request's reservation and claim match its decision again before the hold clears (G1).
      namedRecordChecks: holdingsRecordChecks<DatabaseTransaction<ApiTables>>(keys, paymentHoldsOf),
    }),
    agentRegistrations: createAgentRegistrations({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      logger,
    }),
    agentChanges: createAgentChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    agentKeyChanges: createAgentKeyChanges({ database, keys, ids: uuidV7Ids, clock: systemClock, challenges, logger }),
    connectionChanges: createConnectionChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      logger,
    }),
    checkAgentKey: checkCredential,
    // Agent X's own OAuth server for MCP connections (6E3a): its routes answer only while AGENTX_MCP_OAUTH is on.
    oauth: {
      authorizing: createOauthAuthorizing({
        database,
        keys,
        clock: systemClock,
        ids: uuidV7Ids,
        logger,
        capabilities,
        clients: oauthClients,
        ceilings: oauthCeilings,
      }),
      device: createOauthDevice({
        database,
        keys,
        clock: systemClock,
        ids: uuidV7Ids,
        logger,
        capabilities,
        clients: oauthClients,
        copies: config.http.webCopies,
        ceilings: oauthCeilings,
      }),
      grants: createOauthGrants({
        database,
        keys,
        ids: uuidV7Ids,
        clock: systemClock,
        logger,
        capabilities,
        securityEvents: recorder,
        clients: oauthClients,
      }),
      consents: createConnectionConsents({
        database,
        keys,
        ids: uuidV7Ids,
        clock: systemClock,
        challenges,
        logger,
        issuer: capabilities.issuer,
        clients: oauthClients,
      }),
      clock: systemClock,
    },
    fundingSourceLinks: createFundingSourceLinks({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      rail,
      partner: partnerName(config.partner),
      logger,
    }),
    fundingSourceReads: createFundingSourceReads({ database, keys, ids: uuidV7Ids, logger }),
    fundingSourceChanges: createFundingSourceChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      rail,
      challenges,
      logger,
    }),
    fundingSourceRenewals: createFundingSourceRenewals({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      rail,
      partner: partnerName(config.partner),
      challenges,
      outbox,
      logger,
    }),
    mandateRegistry: createMandateRegistry({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    mandateAcceptance: createMandateAcceptance({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    agentMandates: createAgentMandates({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    spendRequestDecisions: createSpendRequestDecisions({
      database,
      outbox,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      logger,
      logSample,
      entry: createDecisionEntry({
        gate: createDecisionGate(gateLimitsOf(config.db.poolMax, config.decisionGate)),
      }),
    }),
    spendRequestCancels: createSpendRequestCancels({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    spendRequestReads: createSpendRequestReads({
      database,
      keys,
      ids: uuidV7Ids,
      logger,
      // The partner's own map of its reject codes (5E3); with no partner, none is known.
      ...(rail !== undefined && { blockOf: rail.blockOf }),
    }),
    spendRequestRejects: createSpendRequestRejects({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      logger,
    }),
    spendRequestApprovals: createSpendRequestApprovals({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      logger,
    }),
    paymentMarks: createPaymentMarks({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    paidMarks: createPaymentMarks({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
      mark: 'paid',
    }),
    paymentReads: createPaymentReads({
      database,
      keys,
      ids: uuidV7Ids,
      logger,
      // The partner's own map of its reject codes (5E3); with no partner, none is known.
      ...(rail !== undefined && { blockOf: rail.blockOf }),
    }),
    paymentCaseReferences: createPaymentCaseReferences({ database, keys, ids: uuidV7Ids, logger }),
    spendRequestEvidence: createSpendRequestEvidence({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      logger,
      directory,
    }),
    policySimulations: createPolicySimulations({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    mandateMoves: createMandateMoves({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    policyChanges: createPolicyChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    supplierRegistry: createSupplierRegistry({ database, keys, ids: uuidV7Ids, clock: systemClock, logger }),
    supplierChanges: createSupplierChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    tradeLicences: createTradeLicences({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    organizationChanges: createOrganizationChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    supplierDetailsChanges: createSupplierDetailsChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    supplierRemittance: createSupplierRemittance({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    supplierPayees: createSupplierPayees({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      rail,
      partner: partnerName(config.partner),
      logger,
    }),
    supplierPayeeChanges: createSupplierPayeeChanges({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    supplierVerifications: createSupplierVerifications({
      database,
      keys,
      ids: uuidV7Ids,
      clock: systemClock,
      challenges,
      outbox,
      logger,
    }),
    // D2-3c: the fake bank's steps, for the staging demo; only where the partner is the fake.
    fakeBank: rail?.bank,
    // The partner's messages, where its rail is built (E1b): checked by its signature, kept, then checked with the bank.
    partnerEvents:
      rail &&
      createPartnerEventIntake({
        database,
        rail,
        events: providerEvents,
        securityEvents: recorder,
        clock: systemClock,
      }),
  });
  try {
    await server.listen({ host: config.http.host, port: config.http.port });
  } catch (error) {
    logger.error('api.listen_failed', { err: error });
    // Closed, so nothing it opened keeps the process running.
    await server.close();
    await whenRefused();
    await database.destroy();
    logger.flush();
    host.exitCode = 1;
    return undefined;
  }
  logger.info('api.listening', {
    ports: server
      .addresses()
      .filter((address) => typeof address !== 'string')
      .map((address) => address.port),
  });
  return server;
}
