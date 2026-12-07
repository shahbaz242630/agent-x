// Deploys staging from an operator's own terminal (0e G3a), in this order:
//
//   node deploy/azure/deploy.ts foundation
//   node deploy/azure/deploy.ts secrets --all
//   node deploy/azure/deploy.ts apps
//
// and, later, `secrets --rotate db-app-password [more names]`; `secrets
// --keys`, which creates the app's keys the vault doesn't hold yet (a new one,
// or a new version), and copies the email key as every secrets run does,
// and changes nothing else; `apps
// --keep-running`, which keeps one replica of each app running, billed, until
// `apps` runs again without it (for a test, or while something needs the apps
// up); `alerts`, which changes nothing and says whether the alerts can reach
// their address (the foundation ends with the same check); `dns`, which changes
// nothing and says which DNS records the public doors' hosts still need; and
// `certificates`, which deploys the doors' managed certificates once those
// records are in place and the apps are kept running (G2e-3).
//
// The two secrets that belong to people — the database admin's password and
// Zitadel's first admin's — are pasted from the password manager into a prompt
// that doesn't show what is typed. The six that belong to machines, and the
// app's keys, are made here, in memory. Every one of them reaches Azure only through the
// environment of the child process that runs the deployment: never printed,
// never written to a file, never on a command line, where the process list
// would show it.
//
// Every run, in this order: the signed-in subscription is shown and confirmed;
// the Azure CLI is made to use the pinned Bicep the checks ran, never one it
// downloads for itself; the deployment the run would send is checked by the
// same rules CI runs, with stand-ins in place of every secret; any log alert
// the deployment would move to another workspace is found and, on the
// operator's "y", deleted, since Azure refuses that move only mid-deployment,
// after a clean what-if, and the same run creates the alert again (S172); and
// Azure's own what-if is shown, the deployment waiting for a "y"
// (`--confirm-with-what-if`).
// The apps run only an image that verify.ts has found signed by CI on main at
// the commit being deployed, named by its digest (ADR-002 Amendment E2), and
// only from a clean checkout of that commit: the apps are stamped with it,
// and CI's release job reads the stamp as what Azure was built from (G4-3).
// foundation, secrets and certificates also run only from a clean checkout,
// and once Azure says the deployment succeeded, each records the commit it
// sent in a tag on the migration job, which the release reads too (T1b).
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { promises as systemDns } from 'node:dns';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { setTimeout as sleepFor } from 'node:timers/promises';

import { BICEP_VERSION, installedBicep } from '../../tooling/bicep/bicep.ts';
import { installedCosign } from '../../tooling/cosign/cosign.ts';
import { type KeyPair, newKeyPair, newMasterKey, newPassword, type Random } from '../compose/prepare.ts';
import {
  APP_SIGNER,
  IMAGE_REPOSITORY,
  LOAD_SIGNER,
  type Outcome,
  runCosign,
  type Signer,
  SOURCE_REPOSITORY,
  verifyImage,
} from '../image/verify.ts';
import { NO_LOGIN_IDS, readLoginIds } from '../../packages/platform/src/config/login-ids.ts';
import { MACHINE_ID_HEADER } from '../../packages/platform/src/config/machine-id-header.ts';
import { APP_KEYS, newAppKeys, PUBLIC_HALVES } from './app-keys.ts';
import { type ConsoleState, consolePatch, consoleStateOf, type DoorShape } from './auth-door.ts';
import { expiryLine, expiryProblems } from './secret-expiry.ts';
import { checkLoginImage, pinnedLoginImage } from './login-image.ts';

/** The app's keys and the operator's key's public half (PL-57): each created once, never written again. */
const CREATED_ONCE: readonly string[] = [...APP_KEYS, ...PUBLIC_HALVES.values()];
import { type Checkout, realCheckout, realHistory } from './git.ts';
import type { MigrationState } from './migration-state.ts';
import { describeProblem, LOAD_SERVER_CONNECTIONS, policyProblems } from './policy.ts';
import { deploymentSnapshot, environmentSnapshot, inCopy } from './snapshot.ts';
import { throwawayHost, throwawayServerProblem } from '../../tooling/load/throwaway.ts';
import { readGenerations, type ServerSaid, serverGenerationVerdict, vaultRead } from './server-generation.ts';

const ENVIRONMENT = 'staging';
const REGION = 'uaenorth';
const AZURE_DIR = import.meta.dirname;
/** The group the foundation creates for staging (names.bicep); a test holds the two equal. */
export const RESOURCE_GROUP = 'rg-agentx-staging';
/** The group every alert notifies (names.bicep); a test holds the two equal. */
export const ACTION_GROUP = 'ag-agentx-stg';

/** What the apps deployment reads from the shell (staging.apps.bicepparam); a test holds the two equal. */
export const APP_VARIABLES = {
  digest: 'AGENTX_AZURE_APP_IMAGE_DIGEST',
  release: 'AGENTX_AZURE_RELEASE',
  authHost: 'AGENTX_AZURE_AUTH_HOST',
  appHost: 'AGENTX_AZURE_APP_HOST',
  adminEmail: 'AGENTX_AZURE_ZITADEL_ADMIN_EMAIL',
  apiClientId: 'AGENTX_AZURE_API_OIDC_CLIENT_ID',
  minReplicas: 'AGENTX_AZURE_APP_MIN_REPLICAS',
  // SA6: optional, from the operator's own shell: unset leaves adding a passkey inside Agent X off.
  addPasskeyHost: 'AGENTX_AZURE_ADD_PASSKEY_HOST',
} as const;

/**
 * The parameters file each hand deploy sends, in the order a first deploy runs
 * them. CI's release asks Bicep what each reads (release.ts), to say which to
 * run when a file changes; a test holds this to every parameters file here.
 */
export const DEPLOYMENTS = {
  foundation: `${ENVIRONMENT}.bicepparam`,
  // The partner's alone (AZ5): the roles, the guardrails, the activity log and the budget, which CI never writes.
  access: `${ENVIRONMENT}.access.bicepparam`,
  secrets: `${ENVIRONMENT}.secrets.bicepparam`,
  apps: `${ENVIRONMENT}.apps.bicepparam`,
  certificates: `${ENVIRONMENT}.certificates.bicepparam`,
} as const;
export type Deployment = keyof typeof DEPLOYMENTS;

/**
 * Every part a person or CI deploys that the release's gate reads, in the order they are run: DEPLOYMENTS' five and
 * the deployers (deployers/deployers.bicep), which infra.ts deploys from the partner's own terminal (AZ5).
 */
export const PARTS = [
  'foundation',
  'access',
  'deployers',
  'secrets',
  'apps',
  'certificates',
] as const satisfies readonly (Deployment | 'deployers')[];
export type Part = (typeof PARTS)[number];

/** The command a person runs for a part: deploy.ts for DEPLOYMENTS', infra.ts for the deployers. */
export const commandFor = (part: Part): string => (part === 'deployers' ? 'infra.ts deployers' : `deploy.ts ${part}`);

/**
 * The hand deploys that record the commit they sent (T1b), each in its own tag
 * on the migration job, which CI's release reads already: the gate then takes
 * a changed file only these read as deployed once each one's record has it
 * (release.ts). apps needs none: its stamp is what the workloads run. The
 * deployers record too (AZ5h): before, a change of theirs kept every release red
 * until a hand apps.
 */
export const RECORDED = [
  'foundation',
  'access',
  'deployers',
  'secrets',
  'certificates',
] as const satisfies readonly Part[];
export type Recorded = (typeof RECORDED)[number];

/** The deployments at the subscription, which make or reach beyond the resource group: the rest go into it. */
const AT_SUBSCRIPTION: ReadonlySet<Deployment> = new Set(['foundation', 'access']);

/** The tag that holds a hand deploy's record. */
export const recordTag = (deployment: Recorded): string => `agentx-deployed-${deployment}`;

/** The job that holds the records (apps.bicep); a test holds it to the one CI releases. */
export const RECORDS_JOB = 'job-agentx-stg-migrate';

/** The Container Apps environment the foundation creates (names.bicep), which holds the doors; a test holds the two equal. */
export const APPS_ENVIRONMENT = 'cae-agentx-staging';

/** What the certificates deployment reads from the shell (staging.certificates.bicepparam): the apps' two hosts. */
export const CERTIFICATE_VARIABLES = {
  authHost: APP_VARIABLES.authHost,
  appHost: APP_VARIABLES.appHost,
  addPasskeyHost: APP_VARIABLES.addPasskeyHost,
} as const;

/** AG10: the vault secret holding Zitadel's machine-ID config, which the API reads too (apps.bicep `machineConfig`). */
const MACHINE_CONFIG = 'zitadel-machine-config';

/**
 * Zitadel's machine-ID config (AG10): its webhook's one header, 32 random bytes as hex, as JSON, which Zitadel's
 * `--config` reads as YAML and the API's AGENTX_MACHINE_IDS_CONFIG checks (settings.ts machineIdsConfig).
 */
const newMachineConfig = (random: Random): string =>
  JSON.stringify({
    Machine: { Identification: { Webhook: { Headers: { [MACHINE_ID_HEADER]: random(32).toString('hex') } } } },
  });

/**
 * Every secret the vault holds, by its name there, with the variable
 * staging.secrets.bicepparam reads it from and who makes it. A test holds this
 * equal to the parameters file and to the secrets the deployment creates.
 * - person: pasted from the password manager
 * - machine: a fresh login, made here
 * - pair: the login container's key pair, both halves made together
 * - once: Zitadel's master key, and its machine-ID config (AG10); a fresh one goes every run, and Azure
 *   keeps only the first
 * - issued: given by a service we are a client of, pasted by a person, and
 *   written only by name (`--rotate`): it exists only once that service does,
 *   so a first `--all` can't have it (B2-6)
 * - ids: login service user IDs a person pastes (SA2b), written only by name
 *   like an issued one; any run writes `none` (off) for one the vault lacks, so
 *   the apps always have it to mount and the feature stays off until then
 * - seeded: made here like a machine login, and also by any run the vault lacks
 *   it on (`--keys`, the Approve path's, among them), so the app that mounts it
 *   always finds it; a new one signs everyone out of the login pages once, and
 *   the API's own sessions stay (SA5)
 */
export const VAULT_SECRETS: Readonly<
  Record<
    string,
    {
      readonly variable: string;
      readonly source: 'person' | 'machine' | 'pair' | 'once' | 'issued' | 'ids' | 'seeded';
    }
  >
> = {
  'db-admin-password': { variable: 'AGENTX_AZURE_POSTGRES_ADMIN_PASSWORD', source: 'person' },
  'db-owner-password': { variable: 'AGENTX_AZURE_DB_OWNER_PASSWORD', source: 'machine' },
  'db-app-password': { variable: 'AGENTX_AZURE_DB_APP_PASSWORD', source: 'machine' },
  'db-backup-password': { variable: 'AGENTX_AZURE_DB_BACKUP_PASSWORD', source: 'machine' },
  'db-operator-password': { variable: 'AGENTX_AZURE_DB_OPERATOR_PASSWORD', source: 'machine' },
  'db-zitadel-password': { variable: 'AGENTX_AZURE_DB_ZITADEL_PASSWORD', source: 'machine' },
  'zitadel-admin-password': { variable: 'AGENTX_AZURE_ZITADEL_ADMIN_PASSWORD', source: 'person' },
  'login-client-private-key': { variable: 'AGENTX_AZURE_LOGIN_CLIENT_PRIVATE_KEY', source: 'pair' },
  'login-client-public-key': { variable: 'AGENTX_AZURE_LOGIN_CLIENT_PUBLIC_KEY', source: 'pair' },
  'zitadel-masterkey': { variable: 'AGENTX_AZURE_ZITADEL_MASTERKEY', source: 'once' },
  // AG10: Zitadel's config file naming the header its processes ask the API for their machine IDs with.
  [MACHINE_CONFIG]: { variable: 'AGENTX_AZURE_ZITADEL_MACHINE_CONFIG', source: 'once' },
  'api-oidc-client-secret': { variable: 'AGENTX_AZURE_API_OIDC_CLIENT_SECRET', source: 'issued' },
  // B5-3: the token Zitadel gave the API's read-only service user, for the admins' addresses.
  'zitadel-directory-token': { variable: 'AGENTX_AZURE_ZITADEL_DIRECTORY_TOKEN', source: 'issued' },
  // B6-3c: the token Zitadel gave the API's service user with Org User Manager, for removing second factors.
  'zitadel-reset-token': { variable: 'AGENTX_AZURE_ZITADEL_RESET_TOKEN', source: 'issued' },
  // SA2b: who makes our own routine changes in the login service, and our API's service users they are made for
  // (AGENTX_IDP_OUR_*). Kept in the vault, never the public repository: the list tells an attacker which to aim at.
  'zitadel-our-actors': { variable: 'AGENTX_AZURE_ZITADEL_OUR_ACTORS', source: 'ids' },
  'zitadel-our-service-users': { variable: 'AGENTX_AZURE_ZITADEL_OUR_SERVICE_USERS', source: 'ids' },
  // SA5: the key the login pages sign their sessions cookie with (ZITADEL_SESSION_COOKIE_SECRET), apart from their
  // login key, so rotating that key no longer signs everyone out of the pages.
  'login-cookie-secret': { variable: 'AGENTX_AZURE_LOGIN_COOKIE_SECRET', source: 'seeded' },
};

/** SA2b: the two lists go together, both or neither (config.ts), so a run that writes one writes both. */
const OUR_LOGIN_LISTS: readonly string[] = Object.keys(VAULT_SECRETS).filter(
  (name) => VAULT_SECRETS[name]?.source === 'ids',
);

/** What the vault holds for a list of ours until the partner writes it: no list, so the feature stays off. */
export { NO_LOGIN_IDS };

/**
 * The secrets every secrets run copies from an Azure service of the
 * foundation (secrets.bicep, B5-3): nobody pastes or makes them, and no
 * variable carries them, so none passes through this machine.
 */
export const COPIED_SECRETS: readonly string[] = ['acs-access-key'];

/**
 * The app's keys (app-keys.json), fresh on every run as one JSON value
 * (staging.secrets.bicepparam). Each is created once: a key the vault holds
 * keeps its value, whatever a run brings.
 */
export const APP_KEYS_VARIABLE = 'AGENTX_AZURE_APP_KEYS';

const ADMIN_PASSWORD = 'AGENTX_AZURE_POSTGRES_ADMIN_PASSWORD';
const ALERT_EMAIL = 'AGENTX_AZURE_ALERT_EMAIL';
/** staging.bicepparam's databaseSize: always set by the foundation, so a value left in the shell is never what's sent. */
const DATABASE_SIZE = 'AGENTX_AZURE_DATABASE_SIZE';
const ALWAYS_ON = 'AGENTX_AZURE_ALWAYS_ON';
/** staging.bicepparam's databaseDiskGb: as the server has it, since autogrow changes it and Azure refuses a smaller one. */
const DATABASE_DISK = 'AGENTX_AZURE_DATABASE_DISK_GB';
/** A new server's disk (postgres.bicep's least). */
const LEAST_DISK_GB = 32;
/**
 * staging.apps.bicepparam's load run and the load image's digest (D2c): always
 * set by apps, the run only with --load-run, so a plain apps puts the API back.
 */
export const LOAD_VARIABLES = {
  run: 'AGENTX_AZURE_LOAD_RUN',
  digest: 'AGENTX_AZURE_LOAD_IMAGE_DIGEST',
  database: 'AGENTX_AZURE_LOAD_DATABASE_HOST',
} as const;
/** staging.apps.bicepparam's records (T1b), as JSON: the migration job's own, which every apps run carries through. */
export const RECORDS_VARIABLE = 'AGENTX_AZURE_RECORDS';

/** Every variable that carries a secret: the ones the policy check replaces with stand-ins. */
const SECRET_VARIABLES: ReadonlySet<string> = new Set(Object.values(VAULT_SECRETS).map((secret) => secret.variable));

/** What each person-held secret is called when the operator is asked for it. */
const PERSON_LABELS: Readonly<Record<string, string>> = {
  'db-admin-password': "the database admin's password",
  'zitadel-admin-password': "Zitadel's first admin's password",
  'api-oidc-client-secret': "the API's client secret, as Zitadel showed it",
  'zitadel-directory-token': "the API's directory token, as Zitadel showed it for its read-only service user",
  'zitadel-reset-token': "the API's reset token, as Zitadel showed it for its Org User Manager service user",
  'zitadel-our-actors':
    'the Zitadel user IDs that make our own routine changes (the break-glass admin, the set-up service user), comma-separated, or none',
  'zitadel-our-service-users':
    "the Zitadel user IDs of the API's own service users (directory, resets), comma-separated, or none",
};

/** Every secret (`all`), the ones named (`rotate`), or only the app's keys the vault lacks (`keys`). */
export type SecretPlan =
  | { readonly kind: 'all' }
  | { readonly kind: 'rotate'; readonly names: ReadonlySet<string> }
  | { readonly kind: 'keys' };

/** What the operator said of the database server's generation (AZ25): left out unless a flag was given. */
interface ServerFlags {
  readonly server?: ServerSaid;
}

export type Request =
  | ({ readonly command: 'foundation'; readonly loadSize: boolean; readonly alwaysOn: boolean } & ServerFlags)
  | ({ readonly command: 'secrets'; readonly plan: SecretPlan } & ServerFlags)
  | ({
      readonly command: 'apps';
      readonly commit: string | undefined;
      readonly keepRunning: boolean;
      readonly loadRun: boolean;
      /** Stage G's throwaway copy (tooling/load/throwaway.ts), by its server's name: only with `loadRun`. */
      readonly loadDatabase?: string;
      /** A real restore's switch (AZ25, playbook L): the API stopped before the deployment and confirmed stopped after it. */
      readonly apiStopped?: boolean;
      /** The migration job runs the new image to success before the deployment is sent (AZ6), as CI's release does. */
      readonly migrateFirst?: boolean;
    } & ServerFlags)
  | { readonly command: 'access' }
  | { readonly command: 'alerts' }
  | { readonly command: 'dns' }
  | { readonly command: 'certificates' }
  | { readonly command: 'console'; readonly mode: ConsoleMode };

/** What `console` was asked: open Zitadel's console on the auth host, close it, or only say which it is. */
type ConsoleMode = 'open' | 'close' | 'status';

/** The generation flags taken out of a command's options, wherever they stand, and the options left. */
function takeServerFlags(
  command: 'foundation' | 'secrets' | 'apps',
  options: readonly string[],
): { readonly rest: string[]; readonly flags: ServerFlags } {
  const rest: string[] = [];
  let firstServer = false;
  let backTo: number | undefined;
  for (let at = 0; at < options.length; at += 1) {
    const option = options[at];
    if (option === '--first-server' && command === 'foundation' && !firstServer) {
      firstServer = true;
    } else if (option === '--back-to-generation' && backTo === undefined) {
      const value = options[at + 1] ?? '';
      if (!/^(?:0|[1-9]\d?)$/.test(value)) {
        throw new UsageError(
          '--back-to-generation takes the generation database-generation.json names, a whole number from 0 to 99',
        );
      }
      backTo = Number(value);
      at += 1;
    } else if (option !== undefined) {
      rest.push(option);
    }
  }
  const server: ServerSaid = { ...(firstServer ? { firstServer } : {}), ...(backTo === undefined ? {} : { backTo }) };
  return { rest, flags: Object.keys(server).length === 0 ? {} : { server } };
}

export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UsageError';
  }
}

export const USAGE = `Usage, from your own terminal window:
  node deploy/azure/deploy.ts foundation [--load-size] [--always-on] [--first-server] [--back-to-generation <n>]
  node deploy/azure/deploy.ts secrets --all [--back-to-generation <n>]
  node deploy/azure/deploy.ts secrets --rotate <secret name> [...] [--back-to-generation <n>]
  node deploy/azure/deploy.ts secrets --keys [--back-to-generation <n>]
  node deploy/azure/deploy.ts apps [--commit <40-hex commit on main>] [--keep-running] [--load-run [--load-database <throwaway copy>]] [--api-stopped] [--migrate-first] [--back-to-generation <n>]
  (--first-server and --back-to-generation only where deploy.ts asks for them: playbook L, AZ25)
  node deploy/azure/deploy.ts alerts
  node deploy/azure/deploy.ts dns
  node deploy/azure/deploy.ts certificates
  node deploy/azure/deploy.ts access   (the partner's alone: roles, guardrails, activity log, budget; AZ5)
  node deploy/azure/deploy.ts console --open | --close | --status

Zitadel's console (PL-26): the auth host lets a browser sign in and nothing more, so Zitadel's console
and its admin and management services are closed to the internet. To work in the console on staging:
  1. node deploy/azure/deploy.ts console --open     (type y; it says when the console is open)
  2. sign in at https://<auth host>/ui/console and do the work
  3. node deploy/azure/deploy.ts console --close    (the same sitting; it says when it is closed)
Every apps deploy closes it too. While it is open, the console watch fails every few hours and the
infrastructure plan on each merge says so; console --status says which it is now.`;

/** `apps`'s options, each at most once, in either order. */
function parseApps(options: readonly string[]): Request {
  const asked: AppsAsked = { keepRunning: false, loadRun: false };
  for (let at = 0; at < options.length; at += 1) {
    at += appsOption(asked, options[at], options[at + 1] ?? '');
  }
  const { commit, keepRunning, loadRun, loadDatabase, apiStopped, migrateFirst } = asked;
  if (loadDatabase !== undefined && !loadRun) {
    throw new UsageError("--load-database is Stage G's load run alone: give --load-run with it");
  }
  if (apiStopped === true && (keepRunning || loadRun)) {
    throw new UsageError(
      "--api-stopped is a real restore's switch alone (playbook L): it keeps the API stopped, so never with --keep-running or --load-run",
    );
  }
  if (loadRun && migrateFirst === true) {
    throw new UsageError(
      "--migrate-first is never with --load-run: it migrates staging's own server, not Stage G's copy, and a load run's API doesn't serve CI's release; run apps --migrate-first alone first, then the load run",
    );
  }
  if (apiStopped === true && migrateFirst === true) {
    throw new UsageError(
      "--migrate-first is never with --api-stopped: a restore's API stays stopped, and playbook L runs migrate on the new server once the deployment has moved the jobs to it",
    );
  }
  return {
    command: 'apps',
    commit,
    keepRunning,
    loadRun,
    ...(loadDatabase === undefined ? {} : { loadDatabase }),
    ...(apiStopped === true ? { apiStopped } : {}),
    ...(migrateFirst === true ? { migrateFirst } : {}),
  };
}

/** What `apps` was asked so far. */
interface AppsAsked {
  commit?: string;
  keepRunning: boolean;
  loadRun: boolean;
  loadDatabase?: string;
  apiStopped?: boolean;
  migrateFirst?: boolean;
}

/** One of apps's options taken into `asked`, each at most once: how many words past it were its value. */
function appsOption(asked: AppsAsked, option: string | undefined, value: string): number {
  if (option === '--keep-running' && !asked.keepRunning) {
    asked.keepRunning = true;
    return 0;
  }
  if (option === '--load-run' && !asked.loadRun) {
    asked.loadRun = true;
    return 0;
  }
  if (option === '--api-stopped' && asked.apiStopped !== true) {
    asked.apiStopped = true;
    return 0;
  }
  if (option === '--migrate-first' && asked.migrateFirst !== true) {
    asked.migrateFirst = true;
    return 0;
  }
  if (option === '--commit' && asked.commit === undefined && COMMIT.test(value)) {
    asked.commit = value;
    return 1;
  }
  if (option === '--load-database' && asked.loadDatabase === undefined && /^[^-]/.test(value)) {
    asked.loadDatabase = loadDatabaseOf(value);
    return 1;
  }
  throw new UsageError(
    'apps takes --keep-running, --load-run, --load-database with the throwaway copy, --commit with one full 40-hex commit, --api-stopped, --migrate-first and --back-to-generation <n>, each at most once',
  );
}

/** The copy's host as apps.bicep takes it, or empty: only ever a copy's, as parseApps refused any other name. */
const loadDatabaseHostOf = (loadDatabase: string | undefined): string =>
  loadDatabase === undefined ? '' : throwawayHost(loadDatabase);

/** Stage G's throwaway copy, by its name alone: anything else, staging's own server above all, is refused here. */
function loadDatabaseOf(name: string): string {
  const problem = throwawayServerProblem(name);
  if (problem !== undefined) throw new UsageError(problem);
  return name;
}

/** What the operator asked for, or a UsageError saying why it can't be done. */
export function parseArguments(argv: readonly string[]): Request {
  const [command, ...options] = argv;
  if (command === 'console') return { command, mode: consoleModeOf(options) };
  if (command === 'access' || command === 'alerts' || command === 'dns' || command === 'certificates') {
    if (options.length > 0) throw new UsageError(`${command} takes no options, not ${options.join(' ')}`);
    return { command };
  }
  if (command !== 'foundation' && command !== 'apps' && command !== 'secrets') {
    throw new UsageError(
      `say foundation, access, secrets, apps, alerts, dns, certificates or console, not ${command ?? 'nothing'}`,
    );
  }
  const { rest, flags } = takeServerFlags(command, options);
  if (command === 'apps') return { ...parseApps(rest), ...flags };
  if (command === 'secrets') return { command, plan: parseSecretPlan(rest), ...flags };
  const known = ['--load-size', '--always-on'];
  if (rest.every((option) => known.includes(option)) && new Set(rest).size === rest.length) {
    return { command, loadSize: rest.includes('--load-size'), alwaysOn: rest.includes('--always-on'), ...flags };
  }
  throw new UsageError(
    `foundation takes only --load-size (the load run's database size), --always-on (the alerts on the jobs stopping, for apps --keep-running), --first-server and --back-to-generation <n> (playbook L), each once, not ${rest.join(' ')}`,
  );
}

/** `console`'s one option. */
function consoleModeOf(options: readonly string[]): ConsoleMode {
  const [option, ...more] = options;
  const mode = { '--open': 'open', '--close': 'close', '--status': 'status' }[option ?? ''];
  if (mode === undefined || more.length > 0) {
    throw new UsageError('console takes one of --open, --close or --status, and nothing else');
  }
  return mode as ConsoleMode;
}

/** The plan a secrets run's options ask for, or a UsageError saying why it can't be done. */
function parseSecretPlan(options: readonly string[]): SecretPlan {
  const [mode, ...names] = options;
  if (mode === '--all') {
    if (names.length > 0) throw new UsageError('--all takes no names: it writes every secret');
    return { kind: 'all' };
  }
  if (mode === '--keys') {
    if (names.length > 0)
      throw new UsageError('--keys takes no names: it creates every key in app-keys.json the vault lacks');
    return { kind: 'keys' };
  }
  if (mode !== '--rotate') {
    throw new UsageError('secrets needs --all (the first run), --rotate <names> or --keys');
  }
  if (names.length === 0) throw new UsageError('--rotate needs at least one secret name');
  for (const name of names) refuseUnrotatable(name);
  // The key pair is one thing: a new private half with the old public one would stop every sign-in.
  const pair = Object.keys(VAULT_SECRETS).filter((name) => VAULT_SECRETS[name]?.source === 'pair');
  const rotated = new Set(names);
  if (pair.some((name) => rotated.has(name))) for (const name of pair) rotated.add(name);
  // So are our two login lists (SA2b): one alone, beside the other's `none`, would stop the API's start.
  if (OUR_LOGIN_LISTS.some((name) => rotated.has(name))) for (const name of OUR_LOGIN_LISTS) rotated.add(name);
  return { kind: 'rotate', names: rotated };
}

/** A UsageError if `--rotate` can't write the name: an app key, no vault secret, or the master key. */
function refuseUnrotatable(name: string): void {
  if (CREATED_ONCE.includes(name)) {
    throw new UsageError(
      `${name} is never written again: what it sealed or signed needs it as it was. A key rotates by a new version in app-keys.json, then secrets --keys (Azure.md)`,
    );
  }
  const secret = VAULT_SECRETS[name];
  if (secret === undefined) {
    throw new UsageError(`${name} isn't a secret the vault holds: ${Object.keys(VAULT_SECRETS).join(', ')}`);
  }
  if (secret.source === 'once') {
    throw new UsageError(
      name === MACHINE_CONFIG
        ? `${name} is never rotated: the API and each Zitadel copy restart onto a new one in their own time, and a copy whose header the API doesn't hold yet can't start (AG10)`
        : `${name} is never rotated: Zitadel can't read what it encrypted with another key (ADR-002 Amendment G2c)`,
    );
  }
}

/** Who pastes a secret: a person, theirs or one a service issued, or our login IDs. */
const pasted = (source: (typeof VAULT_SECRETS)[string]['source']): boolean =>
  source === 'person' || source === 'issued' || source === 'ids';

/** Whether a run writes the secret: `--all` writes all but an issued one or our IDs, which only their names write. */
const planIncludes = (plan: SecretPlan, name: string): boolean => {
  const source = VAULT_SECRETS[name]?.source;
  return (
    (plan.kind === 'all' && source !== 'issued' && source !== 'ids') || (plan.kind === 'rotate' && plan.names.has(name))
  );
};

/** The secrets a person pastes (theirs, the issued ones and our IDs) that a run must ask for. */
export const peopleAskedFor = (plan: SecretPlan): string[] =>
  Object.entries(VAULT_SECRETS)
    .filter(([name, secret]) => pasted(secret.source) && planIncludes(plan, name))
    .map(([name]) => name);

export interface Makers {
  readonly random: Random;
  readonly keyPair: KeyPair;
}

/**
 * Every variable a secrets run sets: a value for each secret the plan writes,
 * and an empty one for each it leaves as the vault has it (the parameters file
 * refuses a missing one, so a misspelt name can't pass for a rotation). The
 * master key and the app's keys always go, fresh; Azure keeps only the first
 * of each. A list of our login IDs the vault doesn't hold (`held`: its enabled
 * secrets) goes as `none`, so the apps always have it to mount (SA2b).
 */
export function secretValues(
  plan: SecretPlan,
  people: Readonly<Record<string, string>>,
  makers: Makers = { random: randomBytes, keyPair: newKeyPair },
  held: readonly string[] = [],
): Record<string, string> {
  const mixed = ourListsProblem(people);
  if (mixed !== undefined) throw new Error(mixed);
  const pair = Object.entries(VAULT_SECRETS).some(
    ([name, secret]) => secret.source === 'pair' && planIncludes(plan, name),
  )
    ? makers.keyPair()
    : undefined;
  const values: Record<string, string> = {};
  for (const [name, secret] of Object.entries(VAULT_SECRETS)) {
    const written = planIncludes(plan, name);
    const lacking = !written && !held.includes(name);
    values[secret.variable] =
      secret.source === 'ids' && lacking
        ? NO_LOGIN_IDS
        : secretValue(
            name,
            secret.source,
            written || (secret.source === 'seeded' && lacking),
            people,
            pair,
            makers.random,
          );
  }
  values[APP_KEYS_VARIABLE] = newAppKeys(makers.random);
  return values;
}

/** The value a secrets run sets for one secret, by who makes it: empty for one the run leaves as it is. */
function secretValue(
  name: string,
  source: (typeof VAULT_SECRETS)[string]['source'],
  written: boolean,
  people: Readonly<Record<string, string>>,
  pair: ReturnType<KeyPair> | undefined,
  random: Random,
): string {
  switch (source) {
    case 'person':
    case 'issued':
    case 'ids': {
      const given = people[name];
      if (written && given === undefined) throw new Error(`${name} was to be written but nobody gave it`);
      return written ? (given ?? '') : '';
    }
    case 'machine':
    case 'seeded':
      return written ? newPassword(random) : '';
    case 'pair':
      if (pair === undefined) return '';
      return name === 'login-client-private-key' ? pair.privatePem : pair.publicPem;
    case 'once':
      return name === MACHINE_CONFIG ? newMachineConfig(random) : newMasterKey(random);
  }
}

/** One line per secret: what the run does with it. Names only, never a value. */
export function describePlan(plan: SecretPlan): string[] {
  const secrets = Object.entries(VAULT_SECRETS).map(([name, secret]) => {
    if (secret.source === 'once') return `  ${name}: written only if the vault has none yet`;
    if (secret.source === 'ids' && !planIncludes(plan, name)) {
      return `  ${name}: kept as the vault has it, or written as ${NO_LOGIN_IDS} (off) if it has none yet`;
    }
    if (secret.source === 'seeded' && !planIncludes(plan, name)) {
      return `  ${name}: kept as the vault has it, or made fresh if it has none yet`;
    }
    if (!planIncludes(plan, name)) return `  ${name}: kept as the vault has it`;
    return pasted(secret.source)
      ? `  ${name}: written, from what you paste`
      : `  ${name}: written, made fresh by this run`;
  });
  return [
    ...secrets,
    ...COPIED_SECRETS.map((name) => `  ${name}: copied from its Azure service, as every run does`),
    ...CREATED_ONCE.map((key) => `  ${key}: written only if the vault has none yet`),
  ];
}

/**
 * Why a person's password won't do, or nothing. The same bar for both: a
 * password manager's generator meets it, and so do Postgres's rules (8 to 128
 * characters, three kinds of four) and Zitadel's default policy (all four
 * kinds). The message never repeats the value.
 */
export function passwordProblems(value: string): string[] {
  const problems: string[] = [];
  if (value.length < 16) problems.push('it is shorter than 16 characters');
  if (value.length > 128) problems.push('it is longer than the 128 characters Postgres accepts');
  if (value.trim() !== value) problems.push('it starts or ends with a space, which a paste may have added');
  const kinds: readonly (readonly [RegExp, string])[] = [
    [/[a-z]/, 'a lower-case letter'],
    [/[A-Z]/, 'an upper-case letter'],
    [/[0-9]/, 'a digit'],
    [/[^A-Za-z0-9]/, 'a symbol'],
  ];
  for (const [pattern, kind] of kinds) if (!pattern.test(value)) problems.push(`it has no ${kind}`);
  return problems;
}

/**
 * Why a secret a service issued won't do, or nothing: it is taken as the
 * service showed it, so only what a paste could have got wrong is refused. The
 * message never repeats the value.
 */
export function issuedProblems(value: string): string[] {
  const problems: string[] = [];
  if (value.length < 16) problems.push('it is shorter than 16 characters, shorter than any service issues');
  if (value.length > 2048) problems.push('it is longer than the 2048 characters the API takes');
  if (value.trim() !== value) problems.push('it starts or ends with a space, which a paste may have added');
  else if (!/^[!-~]*$/.test(value)) problems.push('it holds a space or a character that is not plain visible ASCII');
  return problems;
}

/**
 * Why a list of our login IDs won't do (SA2b), or nothing: as the API's config reads it (settings.ts loginIdList),
 * so a run never writes what would stop the API's start. The message never repeats the value.
 */
export function loginIdProblems(value: string): string[] {
  const read = readLoginIds(value);
  return read.ok ? [] : [read.problem];
}

export const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** A host name as DNS writes it: lower case, two labels or more, none starting or ending with a hyphen. */
const HOST = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const COMMIT = /^[0-9a-f]{40}$/;

/** A client ID as the API's config takes one (AGENTX_OIDC_CLIENT_ID). */
const CLIENT_ID = /^[!-~]{1,255}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

/**
 * What a hidden prompt has been sent so far, one keystroke or paste at a time.
 * Nothing is echoed. Enter ends the line; Ctrl+C cancels it; backspace takes
 * the last character back; other control characters, and the markers a
 * terminal wraps a bracketed paste in, are dropped.
 */
// The keys a hidden prompt reacts to, spelled by code point so no control
// character sits in the source.
const ESCAPE = String.fromCharCode(0x1b);
const CTRL_C = String.fromCharCode(0x03);
const DELETE = String.fromCharCode(0x7f);
const BACKSPACE = String.fromCharCode(0x08);
const PASTE_START = `${ESCAPE}[200~`;
const PASTE_END = `${ESCAPE}[201~`;

export class HiddenLine {
  #value = '';

  feed(text: string): 'more' | 'done' | 'cancelled' {
    for (const character of text.replaceAll(PASTE_START, '').replaceAll(PASTE_END, '')) {
      if (character === '\r' || character === '\n') return 'done';
      if (character === CTRL_C) return 'cancelled';
      if (character === DELETE || character === BACKSPACE) {
        this.#value = this.#value.slice(0, -1);
      } else if (character >= ' ') {
        this.#value += character;
      }
    }
    return 'more';
  }

  get value(): string {
    return this.#value;
  }
}

export class Cancelled extends Error {
  constructor() {
    super('Cancelled: nothing was deployed.');
    this.name = 'Cancelled';
  }
}

export interface Terminal {
  say(line: string): void;
  ask(question: string): Promise<string>;
  askHidden(question: string): Promise<string>;
}

/** The operator's own terminal. Refused when either end isn't one: a hidden prompt needs a keyboard. */
export function realTerminal(): Terminal {
  const { stdin, stdout } = process;
  return {
    say: (line) => {
      stdout.write(`${line}\n`);
    },
    ask: async (question) => {
      const lines = createInterface({ input: stdin, output: stdout });
      try {
        return (await lines.question(question)).trim();
      } finally {
        lines.close();
      }
    },
    askHidden: (question) =>
      new Promise((resolve, reject) => {
        const line = new HiddenLine();
        stdout.write(question);
        stdin.setRawMode(true);
        stdin.resume();
        const finish = (): void => {
          stdin.off('data', onData);
          stdin.setRawMode(false);
          stdin.pause();
          stdout.write('\n');
        };
        const onData = (chunk: Buffer): void => {
          const state = line.feed(chunk.toString('utf8'));
          if (state === 'more') return;
          finish();
          if (state === 'done') resolve(line.value);
          else reject(new Cancelled());
        };
        stdin.on('data', onData);
      }),
  };
}

const yes = (answer: string): boolean => /^y(?:es)?$/i.test(answer);

/**
 * A person's password, asked twice so a slip of the paste is caught, and held
 * to `passwordProblems`, or to `issuedProblems` for a secret a service issued.
 */
export async function askPassword(
  terminal: Terminal,
  label: string,
  tries = 3,
  problemsWith: (value: string) => string[] = passwordProblems,
): Promise<string> {
  for (let attempt = 1; attempt <= tries; attempt += 1) {
    const first = await terminal.askHidden(`Paste ${label} (nothing will show): `);
    const problems = problemsWith(first);
    if (problems.length > 0) {
      terminal.say(`That won't do: ${problems.join('; ')}.`);
      continue;
    }
    const second = await terminal.askHidden('Paste it again: ');
    if (second === first) return first;
    terminal.say('The two pastes differ. Try again.');
  }
  throw new Error(`No usable ${label} after ${String(tries)} tries: nothing was deployed.`);
}

export interface AzResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

export interface Az {
  /** Runs the CLI with the operator's own terminal for its input and output: the status it ends with. */
  interactive(args: readonly string[], values: Readonly<Record<string, string>>): number | null;
  /** Runs the CLI and returns what it printed; `values` go into its environment, as a deployment's do. */
  run(args: readonly string[], values?: Readonly<Record<string, string>>): AzResult;
}

export interface AzInvocation {
  readonly command: string;
  readonly prefix: readonly string[];
  readonly env: Record<string, string>;
}

/**
 * How to start the Azure CLI, and the environment it runs in. On Windows the
 * `az` on the PATH is a .cmd file that runs the CLI's own Python, which Node
 * won't start without a shell; starting that Python directly keeps a shell out
 * of it. The pinned Bicep goes first on the PATH, and the CLI is told to use
 * the one it finds there, not to look for a newer one, and never to install an
 * extension of its own accord.
 */
export function azInvocation(
  platform: NodeJS.Platform,
  base: Readonly<Record<string, string | undefined>>,
  bicep: string,
  exists: (file: string) => boolean = existsSync,
): AzInvocation {
  // The platform's own path rules, so the Windows case reads the same when a test runs it elsewhere.
  const paths = platform === 'win32' ? path.win32 : path.posix;
  const env: Record<string, string> = {};
  for (const [name, value] of Object.entries(base)) if (value !== undefined) env[name] = value;
  // Windows names it Path; a second PATH beside it would leave which one wins to chance.
  const pathKey = Object.keys(env).find((name) => name.toUpperCase() === 'PATH') ?? 'PATH';
  const searched = (env[pathKey] ?? '').split(paths.delimiter).filter((entry) => entry !== '');
  env[pathKey] = [paths.dirname(bicep), ...searched].join(paths.delimiter);
  env.AZURE_BICEP_USE_BINARY_FROM_PATH = 'true';
  env.AZURE_BICEP_CHECK_VERSION = 'false';
  // A command that needs an extension fails rather than installing one unpinned (it offers to, unasked).
  env.AZURE_EXTENSION_USE_DYNAMIC_INSTALL = 'no';
  if (platform !== 'win32') return { command: 'az', prefix: [], env };
  const launcher = searched.map((entry) => paths.join(entry, 'az.cmd')).find((file) => exists(file));
  if (launcher === undefined) {
    throw new Error('The Azure CLI is not on the PATH: install it (winget install -e --id Microsoft.AzureCLI).');
  }
  const python = paths.join(paths.dirname(launcher), '..', 'python.exe');
  if (!exists(python)) throw new Error(`The Azure CLI's own Python isn't at ${python}.`);
  env.AZ_INSTALLER = 'MSI';
  return { command: python, prefix: ['-IBm', 'azure.cli'], env };
}

/**
 * Only the laptop's own network layer prints these (Azure's replies never do: a query's "Failed to resolve
 * column" is Azure's own answer, review S179).
 */
const OFFLINE = /NameResolutionError|getaddrinfo failed/;

/**
 * A command that is one request (`rest`) or only reads (`show`, `list`). Long-running writes (restart, a resize,
 * delete) poll after Azure took them, so a drop while polling must not send them twice.
 */
const repeatable = (args: readonly string[]): boolean =>
  args[0] === 'rest' || args.includes('show') || args.includes('list');

/**
 * Runs a repeatable command again while this computer can't look up Azure's addresses, every 30 s for 10 minutes.
 * S179: a short internet drop lost a finished load step's verdict.
 */
export function retriedWhileOffline(
  run: Az['run'],
  wait: (ms: number) => void,
  note: (line: string) => void,
  tries = 21,
): Az['run'] {
  return (args, values) => {
    let done = run(args, values);
    if (!repeatable(args)) return done;
    for (let attempt = 1; attempt < tries && done.status !== 0 && OFFLINE.test(done.stderr); attempt++) {
      note(
        `Couldn't reach Azure: this computer's internet is down. Trying again in 30 s (${String(attempt)} of ${String(tries - 1)}).`,
      );
      wait(30_000);
      done = run(args, values);
    }
    return done;
  };
}

/** Blocks the thread: the CLI is run synchronously, so the wait between tries is too. */
const waitSync = (ms: number): void => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
};

/** The CLI as every command here runs it (jobs.ts too). */
export function realAz(): Az {
  const invocation = azInvocation(process.platform, process.env, installedBicep());
  const once: Az['run'] = (args, values = {}) => {
    const done = spawnSync(invocation.command, [...invocation.prefix, ...args], {
      cwd: AZURE_DIR,
      env: { ...invocation.env, ...values },
      encoding: 'utf8',
      // A load run's API log comes back whole: ~19 MB with the many-agents phases (S164's review).
      maxBuffer: 128 * 1024 * 1024,
      windowsHide: true,
    });
    // Past the limit Node kills az with nothing on stderr: its own error says why.
    return { status: done.status, stdout: done.stdout, stderr: done.stderr || (done.error?.message ?? '') };
  };
  return {
    interactive: (args, values) =>
      spawnSync(invocation.command, [...invocation.prefix, ...args], {
        cwd: AZURE_DIR,
        env: { ...invocation.env, ...values },
        stdio: 'inherit',
        windowsHide: true,
      }).status,
    run: retriedWhileOffline(once, waitSync, (line) => process.stderr.write(`${line}\n`)),
  };
}

/** Runs the CLI for JSON, or says what went wrong. */
export function azJson(az: Az, args: readonly string[]): unknown {
  const done = az.run([...args, '--output', 'json']);
  if (done.status !== 0) throw new Error(`az ${args.join(' ')} failed:\n${done.stderr.trim()}`);
  return JSON.parse(done.stdout) as unknown;
}

export const text = (value: unknown): string => (typeof value === 'string' ? value : '');

/**
 * A run's values with every secret replaced by a stand-in of the same shape:
 * an empty one stays empty, since that is what decides whether a secret is
 * written, the master key stays 32 characters, and the app's keys stay one
 * JSON value with a key each. Everything else is as given.
 */
export function shapedForPolicy(values: Readonly<Record<string, string>>, random: Random): Record<string, string> {
  const shaped: Record<string, string> = {};
  for (const [name, value] of Object.entries(values)) {
    const bytes = name === VAULT_SECRETS['zitadel-masterkey']?.variable ? 16 : 24;
    shaped[name] =
      name === APP_KEYS_VARIABLE
        ? newAppKeys(random)
        : SECRET_VARIABLES.has(name) && value !== ''
          ? random(bytes).toString('hex')
          : value;
  }
  return shaped;
}

/**
 * The rules CI runs, over the deployment this run would send, with its secrets
 * shaped by `shapedForPolicy`, so a real one never reaches a snapshot file.
 */
export function policyCheck(values: Readonly<Record<string, string>>, random: Random = randomBytes): string[] {
  const shaped = shapedForPolicy(values, random);
  return inCopy((dir) => {
    const { together } = environmentSnapshot(dir, ENVIRONMENT, shaped);
    return policyProblems(together, { region: REGION, environment: ENVIRONMENT }).map(describeProblem);
  });
}

/** A log alert a deployment creates: its name, the workspaces it reads (full IDs), and the API it is written with. */
export interface PlannedAlert {
  readonly name: string;
  readonly scopes: readonly string[];
  readonly apiVersion: string;
}

const LOG_ALERT = 'Microsoft.Insights/scheduledQueryRules';

/** The hand deploys whose Bicep creates log alerts; a test holds this to what each deployment creates. */
export const ALERTING: readonly Deployment[] = ['foundation'];

/**
 * The log alerts a deployment would create, from its own snapshot in the real
 * subscription (deploymentSnapshot), with its secrets shaped as the rules' are.
 */
export function plannedAlerts(
  part: Deployment,
  subscription: string,
  values: Readonly<Record<string, string>>,
  random: Random = randomBytes,
): PlannedAlert[] {
  const shaped = shapedForPolicy(values, random);
  const group = AT_SUBSCRIPTION.has(part) ? undefined : RESOURCE_GROUP;
  return inCopy((dir) =>
    deploymentSnapshot(dir, DEPLOYMENTS[part], group, shaped, subscription)
      .predictedResources.filter((resource) => resource.type === LOG_ALERT)
      .map((alert) => {
        const scopes = (alert.properties as { scopes?: unknown } | undefined)?.scopes;
        return {
          name: alert.name,
          scopes: Array.isArray(scopes) ? scopes.map(text) : [],
          apiVersion: alert.apiVersion,
        };
      }),
  );
}

/** A deployment's name: what it deploys and when, in the characters and the 64 Azure allows. */
export const deploymentName = (part: string, at: Date): string =>
  `agentx-${ENVIRONMENT}-${part}-${at
    .toISOString()
    .replace(/[-:]/g, '')
    .replace(/\.\d+Z$/, 'Z')}`;

/** Finding the image a commit on main was published as, and checking it. */
export interface Images {
  /** The newest commit on main, from GitHub. */
  latestCommit(): Promise<string>;
  /** The digest ghcr.io gives the image its signer tagged with that commit: the app's, or the load test's. */
  digestOf(commit: string, signer?: Signer): Promise<string>;
  /** verify.ts's answer for the image, by digest, at that commit, signed by its signer. */
  verify(image: string, commit: string, signer?: Signer): Outcome;
}

/** Media types a registry may answer a manifest request with. */
const MANIFEST_TYPES = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ');

async function json(url: string, headers: Readonly<Record<string, string>> = {}): Promise<unknown> {
  const response = await fetch(url, { headers, signal: AbortSignal.timeout(30_000) });
  if (!response.ok) throw new Error(`${url} answered ${String(response.status)}`);
  return await response.json();
}

/** GitHub and ghcr.io, both public, so nothing here holds a credential. */
export function realImages(cosign: () => string = installedCosign): Images {
  return {
    latestCommit: async () =>
      text(
        (
          (await json(`https://api.github.com/repos/${SOURCE_REPOSITORY}/commits/main`, {
            accept: 'application/vnd.github+json',
          })) as { sha?: unknown }
        ).sha,
      ),
    digestOf: async (commit, signer = APP_SIGNER) => {
      const repository = signer.repository.replace(/^ghcr\.io\//, '');
      const token = text(
        (
          (await json(`https://ghcr.io/token?scope=repository:${repository}:pull&service=ghcr.io`)) as {
            token?: unknown;
          }
        ).token,
      );
      const response = await fetch(`https://ghcr.io/v2/${repository}/manifests/${commit}`, {
        method: 'HEAD',
        headers: { authorization: `Bearer ${token}`, accept: MANIFEST_TYPES },
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) {
        throw new Error(
          `ghcr.io has no image for ${commit} (${String(response.status)}): has CI published it on main yet?`,
        );
      }
      return response.headers.get('docker-content-digest') ?? '';
    },
    verify: (image, commit, signer = APP_SIGNER) => {
      const binary = cosign();
      return verifyImage(image, commit, (args) => runCosign(args, binary), signer);
    },
  };
}

export interface Steps {
  readonly terminal: Terminal;
  readonly az: Az;
  readonly policy: (values: Readonly<Record<string, string>>) => string[];
  /** The log alerts a deployment would create in the subscription (plannedAlerts). */
  readonly alerts: (
    part: Deployment,
    subscription: string,
    values: Readonly<Record<string, string>>,
  ) => readonly PlannedAlert[];
  /** Whether GitHub's published ranges still match the file the rules are built from. */
  readonly rangesCurrent: () => boolean;
  readonly now: () => Date;
  /** Waits between reads of something Azure finishes later (the jobs app's removal); the clock's own where unset. */
  readonly sleep?: (ms: number) => Promise<void>;
  readonly makers?: Makers;
  readonly images?: Images;
  readonly dns?: DnsLookup;
  /** The folder this runs from, which apps sends the Bicep of (git.ts). */
  readonly checkout?: () => Checkout;
  /** The database server's generation the foundation names: database-generation.json's unless given (AZ25). */
  readonly generation?: number;
  /** What the database holds of the image's migrations, and the migration run ahead of a deployment (AZ6). */
  readonly migrations?: Migrations;
  /** CI's approved infrastructure deploy (AZ5, infra.ts): no person at a prompt. Left out, every question is asked. */
  readonly unattended?: Unattended;
  /** Zitadel's version, and its setup run ahead of the apps when the version moves (AZ29, zitadel-upgrade.ts). */
  readonly zitadel?: ZitadelSetup;
  /** The login pages' image apps sends: staging.apps.bicepparam's zitadelLoginImage (login-image.ts). */
  readonly loginImage?: () => string;
  /** The operator's own shell, for the optional settings it alone gives (SA6's add-a-passkey host); none where unset. */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

/** What a person types at a prompt, which CI's infrastructure deploy takes from its GitHub environment's secrets. */
export type Answer = 'alertEmail' | 'authHost' | 'appHost' | 'adminEmail' | 'apiClientId';

/**
 * A run with no person at the terminal (AZ5): `plan` reads and asks Azure's what-if alone, under the read-only
 * identity; `deploy` sends what the approved plan showed. Each answer stands for its prompt. Every other question
 * fails the run (infra.ts's terminal), so a prompt added later can never be answered by chance.
 */
export interface Unattended {
  readonly mode: 'plan' | 'deploy';
  readonly answers: Readonly<Record<Answer, string>>;
  /**
   * apps planned in a plan whose `secrets --keys` step runs before it (S204 release): what that run makes counts as
   * there, since it will be by the time apps is sent; the approved deploy, after it ran, reads the vault for real.
   */
  readonly secretsFirst?: boolean;
}

/** A prompt's answer: typed by the operator, or the unattended run's. */
async function answer(steps: Steps, which: Answer, question: string): Promise<string> {
  return steps.unattended === undefined ? steps.terminal.ask(question) : steps.unattended.answers[which];
}

/** The database's migrations as apps reads and runs them (AZ6): migration-state.ts and release.ts in a real run. */
export interface Migrations {
  /** What the database on the host holds of the migrations the commit's image brings, read from migrate's runs. */
  state(subscription: string, host: string, commit: string): Promise<MigrationState>;
  /** The migration job updated to the image and run to success, or an error saying what that left. */
  runFirst(subscription: string, commit: string, digest: string): Promise<void>;
}

/** Zitadel's version as apps sends it and as its app runs, and its setup run first when they differ (AZ29). */
export interface ZitadelSetup {
  /** The image staging.apps.bicepparam pins. */
  pinned(): Promise<string>;
  /** The image Zitadel's app runs, or undefined where there is no app yet (a first deploy). */
  running(subscription: string): Promise<string | undefined>;
  /** The setup job given `image` and run to success, or an error saying what that left. */
  runFirst(subscription: string, image: string, from: string): Promise<void>;
}

/** The subscription the CLI is signed in to, said to the operator: its ID. */
export function signedIn(az: Az, say: (line: string) => void): string {
  const account = azJson(az, ['account', 'show']);
  const name = text((account as { name?: unknown }).name);
  const id = text((account as { id?: unknown }).id);
  say(`Signed in to the subscription "${name}" (${id}).`);
  return id;
}

/** The subscription the CLI is signed in to, confirmed by the operator. */
async function confirmSubscription(steps: Steps): Promise<string> {
  const id = signedIn(steps.az, (line) => {
    steps.terminal.say(line);
  });
  // Unattended, GitHub's environment named the subscription the sign-in took, and the partner approved the run.
  if (steps.unattended !== undefined) return id;
  if (!yes(await steps.terminal.ask(`Deploy ${ENVIRONMENT} into it? [y/N] `))) throw new Cancelled();
  return id;
}

/** The CLI must be using the pinned compiler, so what Azure receives is what the checks compiled. */
function confirmBicep(steps: Steps): void {
  const done = steps.az.run(['bicep', 'version']);
  if (done.status !== 0 || !done.stdout.includes(`Bicep CLI version ${BICEP_VERSION} `)) {
    throw new Error(`The Azure CLI isn't using the pinned Bicep ${BICEP_VERSION}:\n${done.stdout}${done.stderr}`);
  }
}

function checkPolicy(steps: Steps, values: Readonly<Record<string, string>>): void {
  steps.terminal.say("Checking the deployment against the project's rules (about 30 seconds)...");
  const problems = steps.policy(values);
  if (problems.length > 0) {
    throw new Error(`The deployment breaks the project's rules, so it wasn't sent:\n${problems.join('\n')}`);
  }
}

/** How a deployment the operator was asked about ended: Azure's state, or Declined when none was made. */
interface Ended {
  readonly state: string;
  readonly outputs: unknown;
}

/**
 * Reads back how a deployment ended. It is never assumed from the CLI's exit
 * status: `--confirm-with-what-if` ends with status 0 when the operator answers
 * no, and then no deployment exists to show (found on the first rehearsal, S18).
 */
function howItEnded(steps: Steps, show: readonly string[]): Ended {
  const done = steps.az.run([
    ...show,
    '--query',
    '{state: properties.provisioningState, outputs: properties.outputs}',
    '--output',
    'json',
  ]);
  if (done.status !== 0) {
    if (done.stderr.includes('DeploymentNotFound')) return { state: 'Declined', outputs: undefined };
    throw new Error(`az ${show.join(' ')} failed:\n${done.stderr.trim()}`);
  }
  const parsed = JSON.parse(done.stdout) as { state?: unknown; outputs?: unknown };
  return { state: text(parsed.state), outputs: parsed.outputs };
}

/** Says how a deployment ended unless it succeeded; true only when it did. */
function succeeded(steps: Steps, name: string, ended: Ended): boolean {
  if (ended.state === 'Succeeded') return true;
  steps.terminal.say(
    ended.state === 'Declined'
      ? 'You answered no at the what-if: nothing was deployed.'
      : `The deployment ${name} ended ${ended.state === '' ? 'in a state Azure did not say' : ended.state}: nothing more was done.`,
  );
  return false;
}

/**
 * Sends one hand deploy: any log alert it would move to another workspace is
 * cleared first (clearMovedAlerts), then Azure's what-if is shown and waits for the
 * operator's "y" (`--confirm-with-what-if`), then how it ended is read back
 * (howItEnded). The foundation is a subscription deployment (it makes the
 * resource group); the rest go into the group. The deployment's outputs when
 * it succeeded; undefined when it didn't, which has been said.
 */
async function sendWithWhatIf(
  steps: Steps,
  subscription: string,
  part: Deployment,
  values: Readonly<Record<string, string>>,
): Promise<unknown> {
  const deleted = await clearMovedAlerts(steps, subscription, part, values);
  let outputs: unknown;
  try {
    outputs = whatIfAndSend(steps, subscription, part, values);
    return outputs;
  } finally {
    // Declined, failed or cut short: the deleted alerts weren't created again, which the operator must not miss.
    if (outputs === undefined && deleted.length > 0) steps.terminal.say(notBack(deleted, part));
  }
}

/** sendWithWhatIf's sending, once the alerts are settled. */
function whatIfAndSend(
  steps: Steps,
  subscription: string,
  part: Deployment,
  values: Readonly<Record<string, string>>,
): unknown {
  const { name, kind, where, create } = deploymentCommand(steps, subscription, part);
  steps.terminal.say(`Azure's what-if follows. Read it, then answer y to deploy (${name}).`);
  const status = steps.az.interactive(create, values);
  if (status !== 0) return undefined;
  const ended = howItEnded(steps, ['deployment', kind, 'show', ...where, '--name', name]);
  return succeeded(steps, name, ended) ? (ended.outputs ?? {}) : undefined;
}

/** The command that sends a deployment with its what-if first (`--confirm-with-what-if`), by its name and where. */
function deploymentCommand(steps: Steps, subscription: string, part: Deployment) {
  const name = deploymentName(part, steps.now());
  const kind = AT_SUBSCRIPTION.has(part) ? 'sub' : 'group';
  const where = ['--subscription', subscription, ...(kind === 'group' ? ['--resource-group', RESOURCE_GROUP] : [])];
  const create = [
    'deployment',
    kind,
    'create',
    ...where,
    ...(kind === 'sub' ? ['--location', REGION] : []),
    '--name',
    name,
    '--parameters',
    DEPLOYMENTS[part],
    '--confirm-with-what-if',
  ];
  return { name, kind, where, create };
}

/**
 * Unattended (AZ5), before anything is changed: Azure's what-if, asked alone (`what-if` in the command's place),
 * which CI's CLI holds to the approved plan, sending nothing. True only when it is the one approved.
 */
function stillApproved(
  steps: Steps,
  subscription: string,
  part: Deployment,
  values: Readonly<Record<string, string>>,
): boolean {
  const { create } = deploymentCommand(steps, subscription, part);
  return steps.az.interactive(create.with(2, 'what-if'), values) === 0;
}

/**
 * The commit this folder is at, which a recorded deploy records: refused when
 * anything in it differs from that commit, since the record says the commit's
 * Bicep is what Azure was built from.
 */
export function sentFrom(steps: Pick<Steps, 'checkout'>, deployment: Recorded): string {
  if (steps.checkout === undefined) throw new Error('No way to read this folder was given.');
  const here = steps.checkout();
  if (!here.clean) {
    throw new Error(
      `This folder is at ${here.head} with changes not committed. ${deployment} records the commit it sends, and CI's release takes the record as what Azure was built from, so the Bicep sent must be a commit's with nothing changed (git switch main, then git pull). Nothing was deployed.`,
    );
  }
  return here.head;
}

/**
 * Records on the migration job that this deploy sent the commit, then reads
 * the record back; true once it holds. Before the first apps run there is no
 * job to hold it, and no release to accept it either, so nothing is recorded.
 * A record that can't be written leaves CI's release red, as it was before T1b.
 */
export function leaveRecord(
  steps: Pick<Steps, 'az' | 'terminal'>,
  subscription: string,
  deployment: Recorded,
  commit: string,
): boolean {
  const job = `/subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/jobs/${RECORDS_JOB}`;
  const tag = recordTag(deployment);
  const unrecorded = (why: string): false => {
    steps.terminal.say(
      `Deployed, but not recorded (${why}): CI's release stays red on what ${deployment} reads until ${commandFor(deployment)} runs again and records (with no earlier record, apps also clears it).`,
    );
    return false;
  };
  try {
    azJson(steps.az, ['tag', 'update', '--resource-id', job, '--operation', 'Merge', '--tags', `${tag}=${commit}`]);
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    if (error.message.includes('(ResourceNotFound)')) {
      steps.terminal.say(
        `No ${RECORDS_JOB} yet (apps creates it), so nothing was recorded: the first apps run stamps what staging runs.`,
      );
      return true;
    }
    return unrecorded(error.message);
  }
  let held: unknown;
  try {
    const read = azJson(steps.az, ['tag', 'list', '--resource-id', job]) as { properties?: { tags?: unknown } } | null;
    held = (read?.properties?.tags as Readonly<Record<string, unknown>> | null | undefined)?.[tag];
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    return unrecorded(error.message);
  }
  if (held !== commit) return unrecorded(`${tag} reads back as ${typeof held === 'string' ? held : 'nothing'}`);
  steps.terminal.say(
    `Recorded on ${RECORDS_JOB}: ${deployment} sent ${commit}. CI's release takes it for what ${deployment} reads.`,
  );
  return true;
}

/**
 * The records the migration job holds now, as JSON for apps.bicep's `records`: a deployment replaces a resource's
 * whole set of tags, so an apps run that left them out removed them, and CI's release then missed a foundation change
 * no foundation had sent (S191 review). Only well-formed records are carried (release.ts recordsIn says any other);
 * none before the first apps run, which creates the job. Any other failed read stops the run before anything is sent:
 * deploying then would lose the records without a word.
 */
async function carriedRecords(steps: Steps, subscription: string): Promise<string> {
  // Loaded when used, as realMigrations does: release.ts imports this file.
  const { azureRefusal, recordsIn } = await import('./release.ts');
  const url = `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/jobs/${RECORDS_JOB}?api-version=${ENVIRONMENT_API}`;
  const done = steps.az.run(['rest', '--method', 'get', '--url', url, '--output', 'json']);
  const unread = (why: string): Error =>
    new Error(
      `Azure didn't give ${RECORDS_JOB}'s tags (${why}), which hold the commit each hand deploy last sent. This apps run would remove them, and CI's release would then miss a change nobody deployed, so nothing was deployed. Run apps again; if it fails the same way, read the job's tags in the Azure portal (Container Apps jobs, ${RECORDS_JOB}, Tags).`,
    );
  if (done.status !== 0) {
    if (!/"code"\s*:\s*"ResourceNotFound"/.test(done.stderr)) throw unread(azureRefusal(done.stderr));
    steps.terminal.say(`No ${RECORDS_JOB} yet (this apps run creates it), so there are no records to keep.`);
    return '{}';
  }
  let tags: unknown;
  try {
    tags = (JSON.parse(done.stdout) as { tags?: unknown } | null)?.tags;
  } catch (error) {
    if (error instanceof SyntaxError) throw unread("its answer wasn't JSON");
    throw error;
  }
  const held = typeof tags === 'object' && tags !== null ? (tags as Readonly<Record<string, unknown>>) : {};
  const records = recordsIn(held, (line) => {
    steps.terminal.say(`${line} This apps run leaves it off the job.`);
  });
  const kept = [...records].map(([deployment, sent]) => deployment + ' sent ' + sent).join('; ');
  steps.terminal.say(
    records.size === 0 ? `${RECORDS_JOB} holds no hand deploy records to keep.` : `Kept on ${RECORDS_JOB}: ${kept}.`,
  );
  return JSON.stringify(Object.fromEntries([...records].map(([deployment, sent]) => [recordTag(deployment), sent])));
}

/**
 * The partner's own deployment (AZ5, access.bicep): every custom role our deployments give, the guardrails, the
 * activity log's setting and the budget. Never unattended: CI's approved deploy may write none of them, so no approved
 * run can widen a role or weaken a guardrail. Recorded, as the foundation is.
 */
async function deployAccess(steps: Steps): Promise<number> {
  if (steps.unattended !== undefined) {
    throw new Error(
      "access is the partner's own deployment, never CI's: run node deploy/azure/deploy.ts access by hand. It was not sent.",
    );
  }
  const commit = sentFrom(steps, 'access');
  const subscription = await confirmSubscription(steps);
  confirmBicep(steps);
  const email = await steps.terminal.ask('Address the budget emails go to (the alert address): ');
  if (!EMAIL.test(email)) throw new Error("That isn't an email address: nothing was deployed.");
  const values = { [ALERT_EMAIL]: email };
  checkPolicy(steps, values);
  if ((await sendWithWhatIf(steps, subscription, 'access', values)) === undefined) return 1;
  steps.terminal.say('Deployed: the custom roles, the guardrails, the activity log setting and the budget.');
  return leaveRecord(steps, subscription, 'access', commit) ? 0 : 1;
}

async function deployFoundation(
  steps: Steps,
  loadSize: boolean,
  alwaysOn: boolean,
  server?: ServerSaid,
): Promise<number> {
  const commit = sentFrom(steps, 'foundation');
  const subscription = await confirmSubscription(steps);
  confirmBicep(steps);
  if (!steps.rangesCurrent()) {
    throw new Error(
      "GitHub's published addresses have changed: it publishes one the file doesn't allow yet, or couldn't be read, and an image pull could fail. Run node deploy/azure/github-ranges.ts --write (or take the waiting data/github-ranges-* branch), merge the change, and redeploy from the merged commit.",
    );
  }
  const found = generationServer(steps, subscription, 'foundation', server);
  const disk = found.disk;
  const email = await answer(steps, 'alertEmail', 'Address the alerts go to: ');
  if (!EMAIL.test(email)) throw new Error("That isn't an email address: nothing was deployed.");
  const admin = await adminPassword(steps, found.server);
  const values = {
    [ALERT_EMAIL]: email,
    [ADMIN_PASSWORD]: admin,
    [DATABASE_SIZE]: loadSize ? 'load' : 'normal',
    [ALWAYS_ON]: alwaysOn ? 'true' : 'false',
    [DATABASE_DISK]: String(disk),
  };
  steps.terminal.say(
    loadSize
      ? "The database goes to the load run's size, D2ads_v5 (about $0.22 an hour, $5.20 a day): it restarts for a few minutes, and the run's measurements (Query Store) switch on. Run foundation again without --load-size the same day to size it back and switch them off."
      : 'The database stays at (or goes back to) its normal size, B1ms; a change of size restarts it for a few minutes.',
  );
  steps.terminal.say(whatFoundationDoesToDeadMen(deadMenOn(steps, subscription), alwaysOn));
  checkPolicy(steps, values);
  const outputs = await sendWithWhatIf(steps, subscription, 'foundation', values);
  if (outputs === undefined) return 1;
  steps.terminal.say('Deployed. What the foundation reports:');
  const reported = outputs as Record<string, { value?: unknown }>;
  for (const [key, output] of Object.entries(reported)) {
    steps.terminal.say(`  ${key}: ${text(output.value)}`);
  }
  const recorded = leaveRecord(steps, subscription, 'foundation', commit);
  const settled = settleDatabase(steps, subscription, text(reported.databaseHost?.value), loadSize);
  if (await alertsReachable(steps, subscription)) return recorded && settled ? 0 : 1;
  steps.terminal.say(
    'The foundation is deployed, but no alert email can reach you yet. Once the address is confirmed, run node deploy/azure/deploy.ts alerts to check.',
  );
  return 1;
}

/**
 * The server admin's password the foundation sends: pasted by the operator. Unattended (AZ5) none goes, as CI never
 * holds a person's secret, and the server keeps its own (postgres.bicep); a first deploy, which must set it, is refused.
 */
async function adminPassword(steps: Steps, server: string | undefined): Promise<string> {
  if (steps.unattended !== undefined) {
    if (server === undefined) {
      throw new Error(
        "There is no database server yet, and a first foundation sets its admin's password, which only the partner holds: run node deploy/azure/deploy.ts foundation by hand. Nothing was deployed.",
      );
    }
    steps.terminal.say("The database admin's password isn't sent: the server keeps its own.");
    return '';
  }
  steps.terminal.say(
    "The database admin's password is set on the server by this run. It must be the one in the password manager: a different one replaces it.",
  );
  return askPassword(steps.terminal, PERSON_LABELS['db-admin-password'] ?? 'the password');
}

/**
 * Staging's own server's name at any generation (names.bicep): the six-character suffix, then `-r<n>` after
 * generation 0. The drill's copy, `-drill`, and a Stage G copy, `-g-<id>`, never fit it.
 */
const OWN_SERVER_NAME = /^psql-agentx-stg-[a-z0-9]{6}(?:-r([1-9]\d?))?$/;

/** A real restore's copy of the live server at "now" (playbook L), which six letters would otherwise pass for a suffix. */
const BEFORE_SERVER = 'psql-agentx-stg-before';

/** Whether a server in the group is staging's own, at any generation: not the drill's, a `-before` or a Stage G copy. */
export const isOwnServer = (name: string): boolean => OWN_SERVER_NAME.test(name) && name !== BEFORE_SERVER;

/**
 * Staging's own server at the generation database-generation.json names, among the group's servers (AZ25): during a
 * real restore the previous generation sits beside it, kept until signed off. An error when there isn't exactly one.
 */
export function servedServerOf<T extends { readonly name?: unknown }>(
  listed: readonly T[],
  generation: number = readGenerations().staging,
): T {
  const served = listed.filter(({ name }) => {
    const own = text(name);
    return isOwnServer(own) && Number(OWN_SERVER_NAME.exec(own)?.[1] ?? 0) === generation;
  });
  const [found] = served;
  if (served.length !== 1 || found === undefined) {
    throw new Error(
      `${RESOURCE_GROUP} holds ${String(served.length)} database servers of its own at generation ${String(generation)}, not one`,
    );
  }
  return found;
}

/** The environment's three letters (names.bicep `shortName`). */
const SHORT = 'stg';

/** A read that fails, as undefined: the generation's verdict then decides what an unread group allows. */
function readOrNothing<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch {
    return undefined;
  }
}

/**
 * The database server the hand deploys name, checked before anything is asked or sent (AZ25, server-generation.ts): a
 * generation whose server isn't there is refused by foundation, secrets and apps alike, since a foundation would make
 * it new and empty and the apps would reach it. Then its disk as the server has it, for the foundation: autogrow
 * changes it and the deployment can't know (S168 review), so sending the first size would ask Azure to shrink it,
 * which it refuses. A first deploy has no server to read; a read that fails gives the least, and a grown disk is then
 * refused by the deployment.
 */
function generationServer(
  steps: Steps,
  subscription: string,
  part: 'foundation' | 'secrets' | 'apps',
  said: ServerSaid = {},
): { readonly disk: number; readonly server: string | undefined } {
  const vaults = readOrNothing(() =>
    azJson(steps.az, [
      'keyvault',
      'list',
      '--subscription',
      subscription,
      '--resource-group',
      RESOURCE_GROUP,
      '--query',
      '[].name',
    ]),
  );
  const listed = readOrNothing(() => {
    const servers = azJson(steps.az, [
      'postgres',
      'flexible-server',
      'list',
      '--subscription',
      subscription,
      '--resource-group',
      RESOURCE_GROUP,
    ]);
    if (!Array.isArray(servers)) throw new TypeError('Azure listed no servers');
    return servers as readonly { name?: unknown; storage?: { storageSizeGb?: unknown } }[];
  });
  const verdict = serverGenerationVerdict({
    short: SHORT,
    generation: steps.generation ?? readGenerations().staging,
    vault: vaultRead(vaults, SHORT),
    servers: listed?.map(({ name }) => text(name)),
    part,
    said,
  });
  if (verdict.kind === 'refused') throw new Error(verdict.why);
  steps.terminal.say(verdict.said);
  const size = listed?.find(({ name }) => text(name) === verdict.server)?.storage?.storageSizeGb;
  const disk = typeof size === 'number' && Number.isSafeInteger(size) && size > LEAST_DISK_GB ? size : LEAST_DISK_GB;
  return { disk, server: verdict.server };
}

/** One of the two rules on the jobs having stopped (main.bicep's name), which foundation sets together. */
export const DEAD_MAN_RULE = 'alert-agentx-stg-anchor-stopped';

/** Whether those rules are on now: undefined where it can't be told, as a first deploy has none. */
function deadMenOn(steps: Steps, subscription: string): boolean | undefined {
  try {
    const enabled = azJson(steps.az, [
      'resource',
      'show',
      '--subscription',
      subscription,
      '--resource-group',
      RESOURCE_GROUP,
      '--resource-type',
      'Microsoft.Insights/scheduledQueryRules',
      '--name',
      DEAD_MAN_RULE,
      '--query',
      'properties.enabled',
    ]);
    return typeof enabled === 'boolean' ? enabled : undefined;
  } catch {
    return undefined;
  }
}

const STOP_THE_EMAILS = 'To stop the emails, run node deploy/azure/deploy.ts foundation.';

/** Foundation sets those rules by its flag alone, so it says what that does to how they are now. */
function whatFoundationDoesToDeadMen(now: boolean | undefined, wanted: boolean): string {
  const where =
    now === undefined ? 'This run' : `The alerts on the jobs stopping are ${now ? 'on' : 'off'} now, and this run`;
  if (!wanted) {
    return now === false
      ? 'The alerts on the jobs stopping are off now, and stay off: staging sleeps.'
      : `${where} ${now === true ? 'turns them off' : 'leaves the alerts on the jobs stopping off'}: staging sleeps.`;
  }
  const said = now === true ? 'The alerts on the jobs stopping are on now, and stay on.' : `${where} turns them on.`;
  return `${said} Staging sleeps, so they email you every 10 minutes unless apps runs with --keep-running. When that ends, run foundation without --always-on.`;
}

/** What apps says of those rules against what it just did: a warning, never a refusal. */
function whatAppsMeansForDeadMen(now: boolean | undefined, keepRunning: boolean): string | undefined {
  if (now === true && !keepRunning) {
    return `The alerts on the jobs stopping are on, and staging now sleeps, so they will email you every 10 minutes. ${STOP_THE_EMAILS}`;
  }
  if (now === false && keepRunning) {
    return 'Nothing is watching for stopped jobs: those alerts are off. To turn them on while this keeps running, run node deploy/azure/deploy.ts foundation --always-on.';
  }
  return undefined;
}

/**
 * Restarts the database when its connection limit is waiting on one, which a deployment doesn't do (postgres.bicep,
 * S167; Microsoft: "you need to restart your server for the new limit to start working"). False, having said what to
 * do, when it's still waiting or can't be told: the deployment itself is done and recorded by then.
 */
function settleDatabase(steps: Steps, subscription: string, host: string, loadSize: boolean): boolean {
  const server = host.split('.')[0] ?? '';
  const where = ['--subscription', subscription, '--resource-group', RESOURCE_GROUP];
  const waiting = () =>
    (
      azJson(steps.az, [
        'postgres',
        'flexible-server',
        'parameter',
        'show',
        ...where,
        '--server-name',
        server,
        '--name',
        'max_connections',
      ]) as { isConfigPendingRestart?: unknown }
    ).isConfigPendingRestart === true;
  try {
    if (!waiting()) return true;
    steps.terminal.say("The database's new connection limit needs a restart, so it restarts now, for a few minutes...");
    const done = steps.az.run(['postgres', 'flexible-server', 'restart', ...where, '--name', server]);
    if (done.status === 0 && !waiting()) return true;
  } catch {
    // Said below: a read that failed leaves the limit as unknown as one still waiting.
  }
  const effect = loadSize
    ? 'so a load run would be refused connections as on run day 5'
    : "so the small server may still hold the load run's limit";
  steps.terminal.say(
    `The database's connection limit may not have taken effect, ${effect}. Run node deploy/azure/deploy.ts foundation${loadSize ? ' --load-size' : ''} again; if this repeats, restart ${server} in the Azure portal.`,
  );
  return false;
}

/**
 * The resource group's database servers by name, and of them staging's own at the configured generation (AZ25): not
 * the drill's, a `-before` or a Stage G copy (tooling/load/throwaway.ts), nor a previous generation kept beside it.
 */
function databaseServers(steps: Steps, subscription: string): { names: readonly string[]; staging: string } {
  const where = ['--subscription', subscription, '--resource-group', RESOURCE_GROUP];
  const listed = azJson(steps.az, ['postgres', 'flexible-server', 'list', ...where]) as readonly { name?: unknown }[];
  const names = listed.map(({ name }) => text(name));
  return { names, staging: text(servedServerOf(listed, steps.generation).name) };
}

/** A database's connection limit, as Azure has it now, and whether a change of it waits on a restart. */
function liveConnectionLimit(steps: Steps, subscription: string, server: string): { limit: number; waiting: boolean } {
  const where = ['--subscription', subscription, '--resource-group', RESOURCE_GROUP];
  const shown = azJson(steps.az, [
    'postgres',
    'flexible-server',
    'parameter',
    'show',
    ...where,
    '--server-name',
    server,
    '--name',
    'max_connections',
  ]) as { value?: unknown; isConfigPendingRestart?: unknown };
  return { limit: Number(shown.value), waiting: shown.isConfigPendingRestart === true };
}

/**
 * The load run's database before anything is sent (4D2e D12): policy.ts counts the load run's connections against the
 * load size's limit, which only `foundation --load-size` sets, and only once its restart has taken. A smaller limit,
 * one still waiting, or one that can't be read stops the run, as the API would be refused connections (S167).
 */
function confirmLoadServer(steps: Steps, subscription: string, loadDatabase: string | undefined): void {
  const next =
    loadDatabase === undefined
      ? `Run node deploy/azure/deploy.ts foundation --load-size first (it restarts the server), then apps --load-run again. Nothing was deployed.`
      : `Make Stage G's copy at the load size (deploy/azure/stage-g.ts create), then apps --load-run --load-database ${loadDatabase} again. Nothing was deployed.`;
  let live: { limit: number; waiting: boolean };
  try {
    const { names, staging } = databaseServers(steps, subscription);
    if (loadDatabase !== undefined) confirmThrowaway(loadDatabase, names);
    live = liveConnectionLimit(steps, subscription, loadDatabase ?? staging);
  } catch (error) {
    if (error instanceof ThrowawayRefused) throw error;
    throw new Error(
      `The database's connection limit couldn't be read (${error instanceof Error ? error.message : String(error)}), and the load run is counted against ${String(LOAD_SERVER_CONNECTIONS)}. ${next}`,
      { cause: error },
    );
  }
  // A value that is no number reads as too few, never as enough.
  if (Number.isNaN(live.limit) || live.limit < LOAD_SERVER_CONNECTIONS || live.waiting) {
    throw new Error(
      `The database allows ${String(live.limit)} connections${live.waiting ? ', and a change of it waits on a restart' : ''}, but the load run is counted against ${String(LOAD_SERVER_CONNECTIONS)}: the API would be refused connections. ${next}`,
    );
  }
  if (loadDatabase !== undefined) {
    steps.terminal.say(
      `Stage G's run: the API, its jobs app and the load jobs reach ${loadDatabase}, never staging's own database, and keep its anchors in its own container; email, the activity downloads and the second-factor resets are off on it. Every other job stays on staging's server.`,
    );
  }
}

/** Stage G's copy refused before anything is sent: one Azure doesn't list. */
class ThrowawayRefused extends Error {}

/**
 * Stage G's copy among the group's servers (4D2e): there before anything is sent. Its name was checked already
 * (parseApps), which staging's own server can never fit (tooling/load/throwaway.ts).
 */
function confirmThrowaway(loadDatabase: string, names: readonly string[]): void {
  if (!names.includes(loadDatabase)) {
    throw new ThrowawayRefused(
      `${RESOURCE_GROUP} holds no server ${loadDatabase}: make Stage G's copy first (deploy/azure/stage-g.ts create). Nothing was deployed.`,
    );
  }
}

/** The jobs app's identity, which the foundation makes (names.bicep, 4D2e D13). */
const JOBS_IDENTITY = 'id-agentx-stg-jobs';

/**
 * The load run's jobs app runs as its own identity, which the foundation makes and the secrets deployment lets read
 * its secrets (4D2e D13). Without it Azure would refuse the deployment half-way, naming a missing resource; so it is
 * read first, and its absence said plainly.
 */
function confirmJobsIdentity(steps: Steps, subscription: string): void {
  const done = steps.az.run([
    'identity',
    'show',
    '--subscription',
    subscription,
    '--resource-group',
    RESOURCE_GROUP,
    '--name',
    JOBS_IDENTITY,
  ]);
  if (done.status === 0) return;
  const identity = `The jobs app's identity (${JOBS_IDENTITY})`;
  const why = done.stderr.includes('NotFound') ? "isn't there yet" : `couldn't be read (${done.stderr.trim()})`;
  throw new Error(
    `${identity} ${why}: the load run's jobs app runs as it. Run node deploy/azure/deploy.ts foundation first, then secrets (which lets it read its secrets), then apps --load-run again. Nothing was deployed.`,
  );
}

/** Where Azure Resource Manager answers: a list's next page must be there too. */
export const ARM = 'https://management.azure.com/';

/** The first version of the action group API that says whether an address is confirmed (`verificationStatus`, S20). */
const ACTION_GROUP_API = '2026-03-01-preview';

/** How many times the operator is asked to confirm the alert address before the run gives up. */
const CONFIRM_TRIES = 3;

/** Why an alert address gets nothing, or nothing when it gets every alert. */
function addressProblem(receiver: { readonly status?: unknown; readonly verificationStatus?: unknown }): string {
  if (receiver.status !== 'Enabled') return `Azure has it switched off (${text(receiver.status) || 'no status'})`;
  if (receiver.verificationStatus !== 'Verified') {
    return `it isn't confirmed (${text(receiver.verificationStatus) || 'Azure did not say'})`;
  }
  return '';
}

/**
 * Each email address the alert group notifies that gets nothing, with why.
 * A group that is off sends nothing to anyone, whatever its receivers say.
 */
function unreachedAddresses(steps: Steps, subscription: string): string[] {
  const group = azJson(steps.az, [
    'rest',
    '--method',
    'get',
    '--url',
    `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.Insights/actionGroups/${ACTION_GROUP}?api-version=${ACTION_GROUP_API}`,
  ]) as {
    properties?: {
      enabled?: unknown;
      emailReceivers?: readonly { emailAddress?: unknown; status?: unknown; verificationStatus?: unknown }[];
    };
  };
  const receivers = group.properties?.emailReceivers ?? [];
  if (receivers.length === 0) throw new Error(`${ACTION_GROUP} has no email address, so no alert is emailed.`);
  if (group.properties?.enabled !== true) return [`  every address: ${ACTION_GROUP} itself is switched off`];
  return receivers
    .map((receiver) => ({ address: text(receiver.emailAddress), problem: addressProblem(receiver) }))
    .filter((each) => each.problem !== '')
    .map((each) => `  ${each.address}: ${each.problem}`);
}

/**
 * Whether every alert email reaches its address, the operator asked to
 * confirm any that doesn't. Azure emails a new address a one-time code when the
 * group is saved, valid for 30 minutes, and until the code is entered sends the
 * address nothing, not even a SEV-1, while still calling it Enabled and logging
 * the group as executed: every alert of the first deploy was lost that way
 * (S19). A free trial can't send a test notification, so this reading is the
 * only check short of a real alert (S20).
 */
async function alertsReachable(steps: Steps, subscription: string): Promise<boolean> {
  for (let asked = 0; ; asked += 1) {
    const unreached = unreachedAddresses(steps, subscription);
    if (unreached.length === 0) {
      steps.terminal.say('Alert email: confirmed, so every alert reaches it.');
      return true;
    }
    steps.terminal.say(['No alert email reaches:', ...unreached].join('\n'));
    // Unattended, nobody can confirm the address now: the run says so and ends red.
    if (asked === CONFIRM_TRIES || steps.unattended !== undefined) return false;
    if (asked === 0) {
      steps.terminal.say(
        `Azure emails a one-time code, valid for 30 minutes, when the alert group is saved (from azure-noreply@microsoft.com; look in Junk too). In the Azure portal open Monitor, Alerts, Action groups, ${ACTION_GROUP}, and select Resend if the code has expired or never came.`,
      );
    }
    if (
      (await steps.terminal.ask('Press Enter once the address is confirmed, or type skip: ')).toLowerCase() === 'skip'
    ) {
      return false;
    }
  }
}

/** Says whether the alerts reach their address, changing nothing. */
async function checkAlerts(steps: Steps): Promise<number> {
  const subscription = signedIn(steps.az, (line) => {
    steps.terminal.say(line);
  });
  steps.terminal.say(`Reading ${ACTION_GROUP} in ${RESOURCE_GROUP}; nothing is changed.`);
  if (await alertsReachable(steps, subscription)) return 0;
  steps.terminal.say('Until that changes, no alert email reaches you.');
  return 1;
}

/** More pages than any list of ours fills (Azure gives three secrets a page): a list that runs past it isn't trusted. */
const MAX_PAGES = 100;

/**
 * Every item of a list read through Azure Resource Manager, `what` naming it
 * in any message. Azure answers a page at a time with a link to the next, and
 * may end with an empty one (the vault's secrets, three a page, S19), so every
 * page is read, and only while the links stay on Resource Manager.
 */
export function armList(steps: Pick<Steps, 'az'>, first: string, what: string): unknown[] {
  const items: unknown[] = [];
  let url = first;
  let page = 0;
  while (url !== '') {
    page += 1;
    if (page > MAX_PAGES) {
      throw new Error(`Azure's list of ${what} went past ${String(MAX_PAGES)} pages, so it wasn't trusted.`);
    }
    if (!url.startsWith(ARM)) {
      throw new Error(`Azure's list of ${what} led outside Azure Resource Manager, so it wasn't followed.`);
    }
    const listed = azJson(steps.az, ['rest', '--method', 'get', '--url', url]) as {
      value?: readonly unknown[];
      nextLink?: unknown;
    };
    items.push(...(listed.value ?? []));
    url = text(listed.nextLink);
  }
  return items;
}

/** A log alert as Azure holds it: its full ID, its name, and the workspaces it reads (full IDs). */
interface LiveAlert {
  readonly id: string;
  readonly name: string;
  readonly scopes: readonly string[];
}

/**
 * The log alerts the resource group holds. A first deploy has no group, so no
 * alert to move; any other failure stops the run, since a list that couldn't
 * be read says nothing about which alerts would move.
 */
function liveAlerts(steps: Steps, subscription: string, apiVersion: string): LiveAlert[] {
  let listed: unknown[];
  try {
    listed = armList(
      steps,
      `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/${LOG_ALERT}?api-version=${apiVersion}`,
      "the resource group's log alerts",
    );
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    if (error.message.includes('ResourceGroupNotFound')) return [];
    throw new Error(
      `Couldn't read the log alerts Azure holds now, so it can't be told whether this run would move one to another workspace, which Azure refuses partway through a deployment (S172). Nothing was deployed. Run it again; if this repeats, Azure said:\n${error.message}`,
      { cause: error },
    );
  }
  return listed.map((alert) => {
    const held = alert as { id?: unknown; name?: unknown; properties?: { scopes?: unknown } };
    const scopes = held.properties?.scopes;
    return { id: text(held.id), name: text(held.name), scopes: Array.isArray(scopes) ? scopes.map(text) : [] };
  });
}

/** Scopes compared as Azure compares resource IDs: without case, in any order. */
function sameScopes(held: readonly string[], wanted: readonly string[]): boolean {
  const key = (scopes: readonly string[]): string =>
    scopes
      .map((scope) => scope.toLowerCase())
      .sort()
      .join('\n');
  return key(held) === key(wanted);
}

/** Workspaces by their names, the last part of each ID. */
const workspaceNames = (scopes: readonly string[]): string =>
  scopes.map((scope) => scope.slice(scope.lastIndexOf('/') + 1)).join(', ');

/**
 * Azure won't change the workspace an existing log alert reads ("Scope can
 * not be updated"), and says so only partway through the deployment, after a
 * clean what-if; a failed deployment isn't rolled back (S172). So each alert
 * this deployment would move is found first and, on the operator's "y",
 * deleted, for the same deployment to create it again; on anything else the
 * run stops with nothing deployed and the commands to do it by hand.
 */
async function clearMovedAlerts(
  steps: Steps,
  subscription: string,
  part: Deployment,
  values: Readonly<Record<string, string>>,
): Promise<string[]> {
  if (!ALERTING.includes(part)) return [];
  steps.terminal.say('Checking whether this run moves a log alert to another workspace (about 30 seconds)...');
  const planned = steps.alerts(part, subscription, values);
  const first = planned[0];
  if (first === undefined) return [];
  // A workspace Bicep can only name at deploy time can't be compared, and a wrong "moved" would delete a sound alert.
  const unsettled = planned.find((alert) => alert.scopes.some((scope) => !scope.startsWith('/subscriptions/')));
  if (unsettled !== undefined) {
    throw new Error(
      `Bicep can't say which workspace ${unsettled.name} reads before it is deployed, so whether it moves can't be told. Nothing was deployed: name the workspace by its resource ID in the Bicep.`,
    );
  }
  const wanted = new Map(planned.map((alert) => [alert.name.toLowerCase(), alert.scopes]));
  const moved = liveAlerts(steps, subscription, first.apiVersion).flatMap((alert) => {
    const to = wanted.get(alert.name.toLowerCase());
    return to === undefined || sameScopes(alert.scopes, to) ? [] : [{ ...alert, to }];
  });
  if (moved.length === 0) return [];
  const howMany = moved.length === 1 ? 'a log alert' : `${String(moved.length)} log alerts`;
  steps.terminal.say(
    `This run moves ${howMany} to another workspace. Azure can't move an alert: it refuses partway through the deployment ("Scope can not be updated"), after a clean what-if, and leaves the run half done. So each must be deleted first; this same run then creates it again, reading its new workspace, a few minutes later. If you then answer no at the what-if, or the deployment fails, they stay deleted until ${part} runs again:`,
  );
  for (const alert of moved) {
    steps.terminal.say(`  ${alert.name}: from ${workspaceNames(alert.scopes)} to ${workspaceNames(alert.to)}`);
  }
  // A deletion stays a person's (AZ5): unattended, the run stops here with the same commands.
  if (
    steps.unattended !== undefined ||
    !yes(await steps.terminal.ask('Delete them now so this run recreates them? [y/N] '))
  ) {
    const commands = moved.map((alert) => `  az resource delete --ids ${alert.id}`).join('\n');
    throw new Error(
      `Nothing was deployed, and nothing deleted. To delete them yourself, run:\n${commands}\nthen run node deploy/azure/deploy.ts ${part} again, which creates them.`,
    );
  }
  const deleted: string[] = [];
  for (const alert of moved) {
    const done = steps.az.run(['resource', 'delete', '--ids', alert.id]);
    if (done.status !== 0) {
      const gone = deleted.length === 0 ? '' : ` ${notBack(deleted, part)}`;
      throw new Error(
        `Azure didn't delete ${alert.name}, so nothing was deployed.${gone} Run node deploy/azure/deploy.ts ${part} again: it asks about any still to delete. Azure said:\n${done.stderr.trim()}`,
      );
    }
    steps.terminal.say(`Deleted ${alert.name}.`);
    deleted.push(alert.name);
  }
  return deleted;
}

/** The closing word on alerts a run deleted and didn't create again. */
const notBack = (names: readonly string[], part: Deployment): string =>
  `These alerts were deleted and are not back: ${names.join(', ')}. Run node deploy/azure/deploy.ts ${part} again to create them.`;

/** A secret as the vault lists it: its name, and its current version's URL (never its value). */
interface Listed {
  readonly name: string;
  readonly version: string;
  /** False only when Azure says so: a disabled secret can't be read by the app that holds its URL. */
  readonly enabled: boolean;
  /** Its expiry date (`attributes.exp`, PL-25), when the vault holds one. */
  readonly expires?: number;
}

/**
 * The secrets the vault already holds. A first page alone showed three of
 * nine, and an empty one would let `--all` skip its question (S19).
 */
function secretsInVault(steps: Steps, subscription: string, vault: string): Listed[] {
  return armList(
    steps,
    `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.KeyVault/vaults/${vault}/secrets?api-version=2025-05-01`,
    "the vault's secrets",
  ).map((secret) => {
    const listed = secret as {
      name?: unknown;
      properties?: { secretUriWithVersion?: unknown; attributes?: { enabled?: unknown; exp?: unknown } };
    };
    const expires = listed.properties?.attributes?.exp;
    return {
      name: text(listed.name),
      version: text(listed.properties?.secretUriWithVersion),
      enabled: listed.properties?.attributes?.enabled !== false,
      ...(typeof expires === 'number' ? { expires } : {}),
    };
  });
}

/**
 * What a run did to the app's keys, from the vault's list before and after it:
 * every key must be there, and one the vault held before must still be the
 * version it was. A key written again would leave what it sealed unreadable
 * and what it signed unchecked, so every run checks that `@onlyIfNotExists()`
 * held for each key in the list.
 */
export function keyProblems(
  before: readonly Pick<Listed, 'name' | 'version'>[],
  after: readonly Pick<Listed, 'name' | 'version'>[],
): string[] {
  // AG10: Zitadel's machine-ID config is created once too, and checked alike: every Zitadel copy and the API mount it.
  return [...CREATED_ONCE, MACHINE_CONFIG].flatMap((key) => {
    const machine = key === MACHINE_CONFIG;
    const now = after.find((secret) => secret.name === key);
    if (now === undefined) {
      const stops = machine ? 'no Zitadel copy can start' : "the API won't start";
      return [`${key} isn't in the vault, so ${stops}: run secrets --keys again`];
    }
    const was = before.find((secret) => secret.name === key);
    if (was === undefined || was.version === now.version) return [];
    return [
      machine
        ? `${key} was written again, so a Zitadel copy and the API may hold different headers: restart the API and Zitadel together`
        : `${key} was written again, so what it sealed may not open and what it signed may not check: stop, and follow Azure.md, "A key written again"`,
    ];
  });
}

/** The one key vault the foundation made. */
function vaultIn(steps: Steps, subscription: string): string {
  const vaults = azJson(steps.az, [
    'keyvault',
    'list',
    '--subscription',
    subscription,
    '--resource-group',
    RESOURCE_GROUP,
    '--query',
    '[].name',
  ]);
  const vault = Array.isArray(vaults) && vaults.length === 1 ? text(vaults[0]) : '';
  if (vault === '') throw new Error(`${RESOURCE_GROUP} must hold one key vault: deploy the foundation first.`);
  return vault;
}

/**
 * The issued secrets, our login ID lists and the seeded ones the vault doesn't hold yet (B2-6, SA2b, SA5), and the
 * copied ones (B5-3). An app reads each by its URL, so a deployment without one leaves
 * that app unable to start; each issued one is issued by a service already
 * running, then written by name, and any secrets run copies the rest, makes a
 * seeded one and writes `none` for a list of our login IDs it lacks (SA2b).
 */
export function issuedMissing(held: readonly string[]): string[] {
  return [
    ...Object.entries(VAULT_SECRETS)
      .filter(
        ([name, secret]) =>
          (secret.source === 'issued' || secret.source === 'ids' || secret.source === 'seeded') && !held.includes(name),
      )
      .map(([name]) => name),
    ...COPIED_SECRETS.filter((name) => !held.includes(name)),
    // AG10: created by any secrets run; without it no Zitadel copy can start, and the API refuses to.
    ...(held.includes(MACHINE_CONFIG) ? [] : [MACHINE_CONFIG]),
  ];
}

/**
 * The secrets run that writes what `issuedMissing` found: the issued ones by name, and a seeded one the vault holds
 * disabled (`disabled`) by name too, since a keys run keeps what the vault holds (SA5); for the rest alone, the run
 * that writes nothing else.
 */
export function secretsRunFor(missing: readonly string[], disabled: readonly string[] = []): string {
  const named = missing.filter(
    (name) =>
      VAULT_SECRETS[name]?.source === 'issued' || (VAULT_SECRETS[name]?.source === 'seeded' && disabled.includes(name)),
  );
  return named.length > 0 ? `secrets --rotate ${named.join(' ')}` : 'secrets --keys';
}

/** Our login lists the vault holds but disabled (SA2b): a run never writes none over one silently. */
export const disabledLoginLists = (listed: readonly { readonly name: string; readonly enabled: boolean }[]): string[] =>
  listed.filter((secret) => !secret.enabled && OUR_LOGIN_LISTS.includes(secret.name)).map((secret) => secret.name);

/**
 * Why our two pasted lists won't go together, or nothing (SA2b): both lists or both none, as the API's config
 * requires, or it would refuse to start. Each is checked alone as it is pasted; this checks the pair. Never a value.
 */
export function ourListsProblem(people: Readonly<Record<string, string>>): string | undefined {
  const pastes = OUR_LOGIN_LISTS.map((name) => people[name]);
  if (pastes.some((paste) => paste === undefined)) return undefined;
  const off = pastes.filter((paste) => paste === NO_LOGIN_IDS).length;
  return off === 0 || off === pastes.length
    ? undefined
    : `${OUR_LOGIN_LISTS.join(' and ')} go together: give both as lists of IDs, or both as ${NO_LOGIN_IDS}. One alone would stop the API's start, so nothing was deployed.`;
}

/** What a pasted secret is held to, by who makes it: a person's password, a service's issue, or our login IDs. */
function problemsOf(name: string): (value: string) => string[] {
  const source = VAULT_SECRETS[name]?.source;
  if (source === 'ids') return loginIdProblems;
  return source === 'issued' ? issuedProblems : passwordProblems;
}

/** An --all run on a vault that holds secrets goes on only once the operator types that it rotates everything. */
async function confirmRotateEverything(steps: Steps, held: number): Promise<void> {
  steps.terminal.say(
    `The vault already holds ${String(held)} secrets. --all replaces every one but the master key and Zitadel's machine-ID config: every login changes, so run the set-up job straight after.`,
  );
  if ((await steps.terminal.ask('Type "rotate everything" to go on: ')) !== 'rotate everything') {
    throw new Cancelled();
  }
}

async function deploySecrets(steps: Steps, plan: SecretPlan, server?: ServerSaid): Promise<number> {
  const commit = sentFrom(steps, 'secrets');
  const subscription = await confirmSubscription(steps);
  confirmBicep(steps);
  generationServer(steps, subscription, 'secrets', server);
  const vault = vaultIn(steps, subscription);
  const existing = secretsInVault(steps, subscription, vault);
  // A run that writes the disabled list on purpose (a rotation by name, which always asks for both) may go on.
  const disabled = disabledLoginLists(existing).filter((name) => !planIncludes(plan, name));
  if (disabled.length > 0) {
    throw new Error(
      `The vault holds ${disabled.join(' and ')} disabled. This run would write none over it, a new version, and the list in it would be lost, so nothing was deployed. Enable it again in the vault, or write both lists by name: secrets --rotate ${OUR_LOGIN_LISTS.join(' ')}.`,
    );
  }
  if (plan.kind === 'all' && existing.length > 0) await confirmRotateEverything(steps, existing.length);
  steps.terminal.say('This run:');
  for (const line of describePlan(plan)) steps.terminal.say(line);
  const people: Record<string, string> = {};
  for (const name of peopleAskedFor(plan)) {
    people[name] = await askPassword(steps.terminal, PERSON_LABELS[name] ?? name, 3, problemsOf(name));
  }
  // None of our lists is disabled here (above): one the vault holds is kept as it is.
  const values = secretValues(
    plan,
    people,
    steps.makers,
    existing.map((listed) => listed.name),
  );
  checkPolicy(steps, values);
  const started = steps.now();
  if ((await sendWithWhatIf(steps, subscription, 'secrets', values)) === undefined) return 1;
  const now = secretsInVault(steps, subscription, vault);
  // PL-25: each secret with its expiry date, read back; one this run wrote must carry the schedule's.
  steps.terminal.say('Deployed. The vault now holds:');
  for (const secret of now.toSorted((one, other) => Number(one.name > other.name) - Number(one.name < other.name))) {
    steps.terminal.say(expiryLine(secret));
  }
  const problems = [...keyProblems(existing, now), ...expiryProblems(existing, now, started, steps.now())];
  for (const problem of problems) steps.terminal.say(problem);
  if (problems.length > 0) return 1;
  steps.terminal.say(
    `The app's ${String(CREATED_ONCE.length)} keys and public halves, and Zitadel's machine-ID config, are there, and none that was there before was written again. Every secret this run wrote carries the schedule's expiry date (secret-expiry.json).`,
  );
  // Recorded only once the keys are sound: a release on a vault missing one would start an API that can't.
  const recorded = leaveRecord(steps, subscription, 'secrets', commit);
  if (plan.kind === 'rotate' && [...plan.names].some((secret) => secret.startsWith('db-'))) {
    steps.terminal.say('A database login changed: start the set-up job now, so the server takes it.');
  }
  return recorded ? 0 : 1;
}

/**
 * What is wrong with a host's shape, said without its value: in CI the value is a masked secret, so the reason is
 * all the log can show (S192: the first unattended apps plan stopped on one).
 */
export function hostShapeProblem(host: string): string {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) return 'it starts with a scheme such as https://: give the name alone';
  if (/\s/.test(host)) return 'it holds a space or a line break';
  if (host.includes('/')) return 'it holds a slash: give the name alone, no path';
  if (/:\d*$/.test(host)) return 'it ends with a port: give the name alone';
  if (!host.includes('.')) return 'it has no dot: give the whole name';
  return "it isn't a DNS name (letters, digits and hyphens, dot-separated)";
}

/** A host name the operator types, held to DNS's shape. */
async function askHost(steps: Steps, which: 'authHost' | 'appHost', question: string): Promise<string> {
  const host = (await answer(steps, which, question)).toLowerCase();
  if (!HOST.test(host)) {
    throw new Error(`${host} isn't a host name (${hostShapeProblem(host)}): nothing was deployed.`);
  }
  return host;
}

/**
 * SA6: the add-a-passkey page's host, from the operator's own shell (AGENTX_AZURE_ADD_PASSKEY_HOST), in lower case:
 * empty, the default, leaves adding a passkey inside Agent X off. Given, it must be a host directly below the auth host
 * (a passkey made there is the login service's own), and is a door with a certificate and DNS records of its own.
 */
export function addPasskeyHostOf(env: Readonly<Record<string, string | undefined>> = {}, authHost: string): string {
  const host = (env[APP_VARIABLES.addPasskeyHost] ?? '').trim().toLowerCase();
  if (host === '') return '';
  // One label directly below: the release's drift check (drift.ts SHELL_MARKERS) matches no deeper host.
  const label = host.endsWith(`.${authHost}`) ? host.slice(0, -authHost.length - 1) : '';
  if (!HOST.test(host) || label === '' || label.includes('.')) {
    throw new Error(
      `${APP_VARIABLES.addPasskeyHost} must be a host just below the sign-in host (addkey.${authHost}): nothing was deployed.`,
    );
  }
  return host;
}

/** The two doors' hosts, typed by the operator, in lower case, and not the same. */
async function askHosts(steps: Steps): Promise<{ readonly authHost: string; readonly appHost: string }> {
  const authHost = await askHost(steps, 'authHost', 'Host for sign-in (Zitadel): ');
  const appHost = await askHost(steps, 'appHost', 'Host for the app (the API): ');
  if (authHost === appHost) throw new Error('The two hosts must differ: nothing was deployed.');
  return { authHost, appHost };
}

/** Looking a host's records up in public DNS. */
export interface DnsLookup {
  /** The host's IPv4 addresses; none when it has none. */
  addresses(host: string): Promise<readonly string[]>;
  /** The host's TXT records, each one's strings joined; none when it has none. */
  texts(host: string): Promise<readonly string[]>;
}

/** Answers that mean the name has no record of the kind asked: nothing found, not a failure. */
const NO_RECORD: ReadonlySet<unknown> = new Set(['ENOTFOUND', 'ENODATA']);

/** The machine's own resolver, as a browser on it would see the hosts. */
export function realDns(resolver: Pick<typeof systemDns, 'resolve4' | 'resolveTxt'> = systemDns): DnsLookup {
  const found = async <T>(host: string, look: () => Promise<T[]>): Promise<T[]> => {
    try {
      return await look();
    } catch (error) {
      if (NO_RECORD.has((error as { code?: unknown }).code)) return [];
      throw new Error(`Looking up ${host} failed: ${String(error)}`, { cause: error });
    }
  };
  return {
    addresses: (host) => found(host, () => resolver.resolve4(host)),
    texts: async (host) => (await found(host, () => resolver.resolveTxt(host))).map((strings) => strings.join('')),
  };
}

/** What a door's host's DNS records carry: the environment's public address and its verification code. */
export interface EnvironmentDns {
  readonly ip: string;
  readonly verification: string;
}

/** The API version the apps and jobs are deployed with (apps.bicep), for reading the environment and its certificates. */
const ENVIRONMENT_API = '2026-01-01';

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const VERIFICATION_CODE = /^[0-9A-F]{64}$/;

const environmentUrl = (subscription: string): string =>
  `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/managedEnvironments/${APPS_ENVIRONMENT}`;

/** The environment's address and verification code, read through Azure Resource Manager. */
function environmentDns(steps: Steps, subscription: string): EnvironmentDns {
  const environment = azJson(steps.az, [
    'rest',
    '--method',
    'get',
    '--url',
    `${environmentUrl(subscription)}?api-version=${ENVIRONMENT_API}`,
  ]) as { properties?: { staticIp?: unknown; customDomainConfiguration?: { customDomainVerificationId?: unknown } } };
  const ip = text(environment.properties?.staticIp);
  const verification = text(environment.properties?.customDomainConfiguration?.customDomainVerificationId);
  if (!IPV4.test(ip) || !VERIFICATION_CODE.test(verification)) {
    throw new Error(
      `Azure gave no public address and verification code for ${APPS_ENVIRONMENT}: deploy the foundation first.`,
    );
  }
  return { ip, verification };
}

export interface DoorRecord {
  readonly type: 'A' | 'TXT';
  readonly name: string;
  readonly value: string;
  /** What the name answers with now. */
  readonly answers: readonly string[];
  readonly ready: boolean;
}

/**
 * The two records each door's host needs (Microsoft, for a custom domain on a
 * route config): an A record for the environment's address, and the only one,
 * since a certificate's validation could otherwise reach another; and a TXT
 * record `asuid.<host>` holding the environment's verification code.
 */
export async function doorRecords(
  dns: DnsLookup,
  hosts: readonly string[],
  environment: EnvironmentDns,
): Promise<DoorRecord[]> {
  const records: DoorRecord[] = [];
  for (const host of hosts) {
    const addresses = await dns.addresses(host);
    records.push({
      type: 'A',
      name: host,
      value: environment.ip,
      answers: addresses,
      ready: addresses.length === 1 && addresses[0] === environment.ip,
    });
    const texts = await dns.texts(`asuid.${host}`);
    records.push({
      type: 'TXT',
      name: `asuid.${host}`,
      value: environment.verification,
      answers: texts,
      ready: texts.includes(environment.verification),
    });
  }
  return records;
}

/** Says each record and whether it is in place; true only when all are. */
function sayRecords(steps: Steps, records: readonly DoorRecord[]): boolean {
  steps.terminal.say(
    "The DNS records the public doors need, at the domain's DNS provider (there, a name is the part before the domain):",
  );
  for (const record of records) {
    const now = record.ready
      ? 'in place'
      : record.answers.length === 0
        ? 'MISSING'
        : `WRONG: it answers ${record.answers.join(', ')}`;
    steps.terminal.say(`  ${record.type.padEnd(3)}  ${record.name}  ${record.value}  (${now})`);
  }
  return records.every((record) => record.ready);
}

function dnsOf(steps: Steps): DnsLookup {
  if (steps.dns === undefined) throw new Error('No way to look up DNS was given.');
  return steps.dns;
}

/** Says which DNS records the doors' hosts still need, changing nothing. */
async function checkDns(steps: Steps): Promise<number> {
  const dns = dnsOf(steps);
  const subscription = signedIn(steps.az, (line) => {
    steps.terminal.say(line);
  });
  const { authHost, appHost } = await askHosts(steps);
  steps.terminal.say(`Reading ${APPS_ENVIRONMENT}'s address and the hosts' DNS; nothing is changed.`);
  const addPasskeyHost = addPasskeyHostOf(steps.env, authHost);
  const hosts = [appHost, authHost, ...(addPasskeyHost === '' ? [] : [addPasskeyHost])];
  const ready = sayRecords(steps, await doorRecords(dns, hosts, environmentDns(steps, subscription)));
  steps.terminal.say(
    ready
      ? 'Every record is in place.'
      : 'Add or fix the records marked above. A new record can take a few minutes to show.',
  );
  return ready ? 0 : 1;
}

/**
 * The apps that keep no replica running. Microsoft asks for an app to be
 * running while its certificate is issued ("When the app is stopped, its
 * ingress doesn't serve the domain validation request"), and whether an app
 * scaled to zero counts isn't written down, so issuance waits for `apps
 * --keep-running`. Every app is asked, since the doors reach all three today;
 * an app no door reaches (the worker, Phase 4) must be left out of this.
 */
function appsKeptAtZero(steps: Steps, subscription: string): string[] {
  const found = azJson(steps.az, [
    'containerapp',
    'list',
    '--subscription',
    subscription,
    '--resource-group',
    RESOURCE_GROUP,
    '--query',
    '[].{name: name, fewest: properties.template.scale.minReplicas}',
  ]);
  const apps = Array.isArray(found) ? (found as readonly { name?: unknown; fewest?: unknown }[]) : [];
  if (apps.length === 0) throw new Error(`${RESOURCE_GROUP} holds no apps: deploy them first.`);
  return apps.filter((app) => typeof app.fewest !== 'number' || app.fewest < 1).map((app) => text(app.name));
}

async function deployCertificates(steps: Steps): Promise<number> {
  const dns = dnsOf(steps);
  const commit = sentFrom(steps, 'certificates');
  const subscription = await confirmSubscription(steps);
  confirmBicep(steps);
  const { authHost, appHost } = await askHosts(steps);
  const addPasskeyHost = addPasskeyHostOf(steps.env, authHost);
  const records = await doorRecords(
    dns,
    [appHost, authHost, ...(addPasskeyHost === '' ? [] : [addPasskeyHost])],
    environmentDns(steps, subscription),
  );
  if (!sayRecords(steps, records)) {
    throw new Error(
      'Every record above must be in place first (node deploy/azure/deploy.ts dns says when): nothing was deployed.',
    );
  }
  const idle = appsKeptAtZero(steps, subscription);
  if (idle.length > 0) {
    throw new Error(
      `A certificate is issued only while its app runs, and ${idle.join(', ')} keep no replica running: run apps --keep-running first. Nothing was deployed.`,
    );
  }
  const values = {
    [CERTIFICATE_VARIABLES.authHost]: authHost,
    [CERTIFICATE_VARIABLES.appHost]: appHost,
    [CERTIFICATE_VARIABLES.addPasskeyHost]: addPasskeyHost,
  };
  checkPolicy(steps, values);
  if ((await sendWithWhatIf(steps, subscription, 'certificates', values)) === undefined) return 1;
  steps.terminal.say('Deployed. The certificates, and how Azure left each:');
  const certificates = armList(
    steps,
    `${environmentUrl(subscription)}/managedCertificates?api-version=${ENVIRONMENT_API}`,
    "the environment's certificates",
  ) as readonly { name?: unknown; properties?: { subjectName?: unknown; provisioningState?: unknown } }[];
  for (const certificate of certificates) {
    steps.terminal.say(
      `  ${text(certificate.name)}: ${text(certificate.properties?.subjectName)}, ${text(certificate.properties?.provisioningState)}`,
    );
  }
  const recorded = leaveRecord(steps, subscription, 'certificates', commit);
  steps.terminal.say(
    'A door answers over https once its certificate has succeeded. Then run apps without --keep-running to stop the billing.',
  );
  return recorded ? 0 : 1;
}

/** The auth host's door (names.bicep `doorName`), which `console` opens and closes. */
const AUTH_DOOR = 'rtagentxstgauth';

const authDoorUrl = (subscription: string): string =>
  `${environmentUrl(subscription)}/httpRouteConfigs/${AUTH_DOOR}?api-version=${ENVIRONMENT_API}`;

/** A staging workload's app (names.bicep `appName`), as the auth door's rules name it. */
export const stagingApp = (workload: string): string => `ca-agentx-stg-${workload}`;

/** The auth door as Azure holds it: which shape its rules are in (none of the two: undefined), and its host as read. */
export interface ConsoleDoor {
  readonly state: DoorShape | undefined;
  readonly customDomains: unknown;
}

/** Reads the auth door through Azure Resource Manager, with read rights alone (the plan's and the watch's identity). */
export function readConsoleDoor(az: Az, subscription: string): ConsoleDoor {
  const door = azJson(az, ['rest', '--method', 'get', '--url', authDoorUrl(subscription)]) as {
    properties?: { rules?: unknown; customDomains?: unknown };
  };
  return {
    state: consoleStateOf(door.properties?.rules, stagingApp),
    customDomains: door.properties?.customDomains,
  };
}

/** What each reading of the auth door means, in plain words: what it is, what it breaks, what next. */
export const CONSOLE_SAID: Readonly<Record<DoorShape | 'neither', string>> = {
  closed:
    "Zitadel's console is closed on the auth host: a browser can sign in, and Zitadel's console and its admin and management services can't be reached from the internet (the normal shape).",
  open: "Zitadel's console is OPEN on the auth host: its console and its admin and management services can be reached from the internet, behind Zitadel's own sign-in. Once the work is done, close it: node deploy/azure/deploy.ts console --close (an apps deploy closes it too).",
  legacy:
    "The auth host's door still routes as every apps deploy sent it before PL-26: Zitadel's console and its admin and management services can be reached from the internet. What next: an apps deploy closes it (the infrastructure plan plans one), or node deploy/azure/deploy.ts console --close does now.",
  neither:
    "The auth host's door routes neither as auth-door.json's closed shape nor its open one: something changed it outside deploy.ts. What broke: paths nobody decided on may be open to the internet, or sign-in may be broken. What next: find who changed it in the resource group's activity log (Microsoft.App/managedEnvironments/httpRouteConfigs/write); if it was not one of us, treat it as Incident-Response-Playbook section B; then run apps, which puts the door back closed.",
};

/**
 * `console` (PL-26): Zitadel's console on the auth host, open for a piece of work and closed straight after. A PATCH
 * of the door's rules alone, its host sent back exactly as read (never az containerapp, never a revision suffix), from
 * one of the two shapes auth-door.json allows to the other, then read back. A door in neither shape is left as it is.
 */
async function deployConsole(steps: Steps, mode: ConsoleMode): Promise<number> {
  const subscription = signedIn(steps.az, (line) => {
    steps.terminal.say(line);
  });
  const door = readConsoleDoor(steps.az, subscription);
  if (door.state === undefined) throw new Error(`${CONSOLE_SAID.neither} Nothing was changed.`);
  const wanted: ConsoleState = mode === 'open' ? 'open' : 'closed';
  if (mode === 'status' || door.state === wanted) {
    steps.terminal.say(CONSOLE_SAID[door.state]);
    return 0;
  }
  const asked =
    mode === 'open'
      ? `Open Zitadel's console on ${ENVIRONMENT}'s auth host?`
      : `Close Zitadel's console on ${ENVIRONMENT}'s auth host?`;
  if (!yes(await steps.terminal.ask(`${asked} [y/N] `))) throw new Cancelled();
  const sent = steps.az.run([
    'rest',
    '--method',
    'patch',
    '--url',
    authDoorUrl(subscription),
    '--body',
    consolePatch(wanted, door.customDomains, stagingApp),
  ]);
  if (sent.status !== 0) {
    throw new Error(
      `Azure refused the change to the auth host's door (${sent.stderr.trim().split('\n')[0] ?? ''}), so the console stays ${door.state}.`,
    );
  }
  const after = readConsoleDoor(steps.az, subscription).state;
  if (after !== wanted) {
    throw new Error(
      `Azure took the change, but the auth host's door now reads ${after ?? 'as neither shape'}, not ${wanted}. Run console --status in a minute; if it still isn't ${wanted}, run apps, which puts the door back closed.`,
    );
  }
  steps.terminal.say(CONSOLE_SAID[after]);
  if (after === 'open') {
    steps.terminal.say(
      'A change to a door can take a minute to reach the internet. Work in the console, then close it in this same sitting.',
    );
  }
  return 0;
}

/**
 * The apps are stamped with the release, and CI's release job takes the stamp
 * to say which commit Azure's set-up was built from (release.ts): so the
 * Bicep sent must be that commit's, exactly.
 */
function confirmCheckoutIs(steps: Steps, release: string): void {
  if (steps.checkout === undefined) throw new Error('No way to read this folder was given.');
  const here = steps.checkout();
  if (here.head !== release || !here.clean) {
    throw new Error(
      `This folder is at ${here.head}${here.clean ? '' : ' with changes not committed'}, but the image is for ${release}. apps sends this folder's Bicep and stamps the apps with ${release}, so the two must be the same commit, with nothing changed (git switch main, then git pull). Nothing was deployed.`,
    );
  }
}

/**
 * The load test's image for the same commit (D2c), checked as the app's is but
 * against its own signer: built by hand from main (load-image.yml), so it may
 * not exist yet for a newer commit.
 */
async function verifiedLoadImage(steps: Steps, images: Images, release: string): Promise<string> {
  const digest = await images.digestOf(release, LOAD_SIGNER).catch((error: unknown) => {
    throw new Error(
      `The load test's image for ${release} isn't there (${error instanceof Error ? error.message : String(error)}). Build it for main's newest commit first (gh workflow run load-image.yml --ref main, about 10 minutes), then run apps --load-run again. Nothing was deployed.`,
    );
  });
  if (!DIGEST.test(digest)) throw new Error(`ghcr.io gave ${digest} as the load image's digest, which isn't one.`);
  const image = `${LOAD_SIGNER.repository}@${digest}`;
  steps.terminal.say(`The load test's image for the same commit:\n  ${image}`);
  steps.terminal.say('Checking it was signed by the Load image workflow on main at that commit, with its SBOM...');
  const outcome = images.verify(image, release, LOAD_SIGNER);
  if (!outcome.verified) {
    throw new Error(`The load image was refused (${outcome.reason}), so nothing was deployed:\n${outcome.detail}`);
  }
  steps.terminal.say('Verified.');
  steps.terminal.say(
    "The load run: the API as three copies at 2 CPUs and 4 GiB each beside the jobs app at 1 CPU and 2 GiB, all always running (roughly $0.70 to $0.90 an hour at list price: $0.20 to $0.25 a copy, half that for the jobs), its limits raised, email off, and the load test's three jobs. Run apps again without --load-run the same day to put it back.",
  );
  return digest;
}

/** The app the API's jobs run in apart from it (apps.bicep `jobsApp`, 4D2e D13): staging has it in a load run alone. */
const JOBS_APP = 'ca-agentx-stg-jobs';

/** The API, which runs the hand-offs in its own process on staging (apps/api/src/handoff.ts, decision 1). */
const API_APP = 'ca-agentx-stg-api';

const apiUrl = (subscription: string, action = ''): string =>
  `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/containerApps/${API_APP}${action}?api-version=${ENVIRONMENT_API}`;

/** The API's running state as Azure reads it (`Stopped` once stopped), or empty when it can't be read. */
function apiRunningStatus(steps: Steps, subscription: string): string {
  const read = steps.az.run(['rest', '--method', 'get', '--url', apiUrl(subscription)]);
  if (read.status !== 0) return '';
  try {
    return text((JSON.parse(read.stdout) as { properties?: { runningStatus?: unknown } }).properties?.runningStatus);
  } catch {
    return '';
  }
}

/** Says the API is stopped by Azure's own read, or returns false having said so. */
function stopAndConfirm(steps: Steps, subscription: string): boolean {
  const stopped = steps.az.run(['rest', '--method', 'post', '--url', apiUrl(subscription, '/stop')]);
  return stopped.status === 0 && apiRunningStatus(steps, subscription) === 'Stopped';
}

/** What to run once the API is stopped on the restored server (playbook L step 4). */
const THEN_PAUSE = `Set the hand-off pause on the new server now (jobs.ts run db-setup, migrate if needed, then operator.ts handoff-pause), and only then start the API (playbook L: its /start, api-version ${ENVIRONMENT_API}).`;

/**
 * `apps --api-stopped` (AZ25, playbook L): a restored server doesn't hold the hand-off pause set after its point, and
 * no job can reach it before this deployment moves their host, so the API (whose own process hands payments off on
 * staging) is stopped first, and the deployment is sent only once Azure reads it stopped. Staging alone (AZ26): on
 * production the jobs app runs the hand-offs always, so it must be stopped and confirmed too before this serves there
 * (deploy.test.ts fails the day deploy.ts learns another environment).
 */
function stopApi(steps: Steps, subscription: string): void {
  // A load run's jobs app runs the hand-offs too (4D2e D13): it would move to the new host with the rest, unpaused.
  const apps = azJson(steps.az, [
    'containerapp',
    'list',
    '--subscription',
    subscription,
    '--resource-group',
    RESOURCE_GROUP,
    '--query',
    '[].{name: name, state: properties.provisioningState}',
  ]);
  if (!Array.isArray(apps) || apps.some((app) => text((app as { name?: unknown }).name) === JOBS_APP)) {
    const found = Array.isArray(apps)
      ? JOBS_APP + ", a load run's jobs app, is there"
      : "The apps couldn't be read, so " + JOBS_APP + ", a load run's jobs app, can't be told absent";
    throw new Error(
      `${found}: it runs the hand-offs too, and would move to the new server unpaused. Remove it first (Azure portal, Container Apps, ${JOBS_APP}, Delete, or a plain apps run), then run apps --api-stopped again. Nothing was deployed.`,
    );
  }
  if (!stopAndConfirm(steps, subscription)) {
    throw new Error(
      `${API_APP} couldn't be confirmed stopped before the deployment, so the API could hand payments off from a server that doesn't hold the pause yet. Stop it in the Azure portal (Container Apps, ${API_APP}, Stop), then run apps --api-stopped again. Nothing was deployed.`,
    );
  }
  steps.terminal.say(
    `${API_APP} is stopped: it stays stopped through this deployment, and stays so if the what-if is declined (start it as playbook L says).`,
  );
}

/** Sends the apps deployment, the API stopped around it when asked (`--api-stopped`): whether it went, and stayed so. */
async function sendApps(
  steps: Steps,
  subscription: string,
  values: Readonly<Record<string, string>>,
  apiStopped: boolean,
): Promise<boolean> {
  if (apiStopped) stopApi(steps, subscription);
  if ((await sendWithWhatIf(steps, subscription, 'apps', values)) === undefined) return false;
  return !apiStopped || keptStopped(steps, subscription);
}

/**
 * After the deployment: whether a deployment starts a stopped app isn't proven (rehearse on staging first: playbook L,
 * Outstanding-Work AT5), so the API is stopped again at once and read back. Never reported done unless Azure reads it
 * stopped.
 */
function keptStopped(steps: Steps, subscription: string): boolean {
  if (stopAndConfirm(steps, subscription)) {
    steps.terminal.say(`Deployed, and ${API_APP} is still stopped. ${THEN_PAUSE}`);
    return true;
  }
  steps.terminal.say(
    `Deployed, but ${API_APP} couldn't be confirmed stopped: it may be running on a server without the hand-off pause, and handing payments off. Stop it now in the Azure portal (Container Apps, ${API_APP}, Stop) and check it reads Stopped. ${THEN_PAUSE}`,
  );
  return false;
}

/** Says what Azure left of every app and job after an apps deploy, and the load test's jobs when a plain one left them; the apps' names. */
function sayWhatIsDeployed(steps: Steps, subscription: string, loadRun: boolean): readonly string[] {
  const listed = (kind: 'containerapp' | 'containerapp job'): readonly { name?: unknown; state?: unknown }[] => {
    const found = azJson(steps.az, [
      ...kind.split(' '),
      'list',
      '--subscription',
      subscription,
      '--resource-group',
      RESOURCE_GROUP,
      '--query',
      '[].{name: name, state: properties.provisioningState}',
    ]);
    return Array.isArray(found) ? (found as { name?: unknown; state?: unknown }[]) : [];
  };
  steps.terminal.say('Deployed. The apps and jobs, and how Azure left each:');
  const appsLeft = listed('containerapp');
  const jobsLeft = listed('containerapp job');
  for (const each of [...appsLeft, ...jobsLeft]) {
    steps.terminal.say(`  ${text(each.name)}: ${text(each.state)}`);
  }
  // A deployment only adds and changes (incremental): it never removes the load test's jobs.
  if (!loadRun && jobsLeft.some((each) => text(each.name).startsWith('job-agentx-stg-load-'))) {
    steps.terminal.say(
      "The load test's jobs are still there (PL-38's, and Stage G's where its run left them): load.ts finish removes them (D2c).",
    );
  }
  return appsLeft.map((each) => text(each.name));
}

/**
 * After a plain apps, the jobs app a load run left (4D2e D13): a deployment only adds and changes, and staging's API
 * now holds the jobs again (AGENTX_ROLE all), so a jobs app left running would be a second holder of them, always
 * billed. Removed only once the deployment that put the API back has succeeded: the two overlap no longer than a
 * deploy's revisions do, and the lease keeps one leading.
 */
async function removeLeftJobsApp(
  steps: Steps,
  subscription: string,
  appsLeft: readonly string[],
  loadRun: boolean,
): Promise<void> {
  if (loadRun || !appsLeft.includes(JOBS_APP)) return;
  const url = `${ARM}subscriptions/${subscription}/resourceGroups/${RESOURCE_GROUP}/providers/Microsoft.App/containerApps/${JOBS_APP}?api-version=${ENVIRONMENT_API}`;
  const stillThere = `two hold them until it goes. Remove it in the Azure portal (Container Apps, ${JOBS_APP}, Delete), or run apps again.`;
  const done = steps.az.run(['rest', '--method', 'delete', '--url', url]);
  if (done.status !== 0) {
    throw new Error(
      `Deployed, but Azure refused to remove ${JOBS_APP}, which a load run left beside the API, now holding the jobs again: ${stillThere}`,
    );
  }
  // Azure takes a removal (202) before it is done: read until the app is gone, within the wait.
  steps.terminal.say(`Removing ${JOBS_APP}, which the load run left (it takes a minute or two)...`);
  for (let read = 0; read < REMOVAL_READS; read += 1) {
    const found = steps.az.run(['rest', '--method', 'get', '--url', url]);
    if (found.status !== 0 && found.stderr.includes('NotFound')) {
      steps.terminal.say(`Removed ${JOBS_APP}: the API holds the jobs again (4D2e D13).`);
      return;
    }
    await (steps.sleep ?? sleepFor)(REMOVAL_READ_MS);
  }
  throw new Error(
    `Deployed, and Azure took the removal of ${JOBS_APP}, but it was still there ${String((REMOVAL_READS * REMOVAL_READ_MS) / 60_000)} minutes later, beside the API now holding the jobs again: ${stillThere}`,
  );
}

/** How often, and how many times, the jobs app's removal is read back: ten minutes in all. */
const REMOVAL_READ_MS = 10_000;
const REMOVAL_READS = 60;

/**
 * How often, and how many times, the API is read for its revision of the new image being the ready one (AZ7): ten
 * minutes in all, since pulling the image into a new replica can take minutes on its own.
 */
const REVISION_READ_MS = 15_000;
const REVISION_READS = 40;

/** One of the API's revisions as Azure names it, held to that shape before it goes into a URL (release.ts's rule). */
const API_REVISION = /^ca-agentx-stg-api--[a-z0-9]+$/;

/** How Azure has the API's newest revision: its name, whether it is the ready one, and what it runs and how. */
interface NewestRevision {
  readonly name: string;
  readonly ready: boolean;
  readonly image: string;
  readonly provisioning: string;
  readonly running: string;
  readonly active: boolean;
}

/** A read through Resource Manager as JSON properties, or undefined when Azure didn't answer it with any. */
function armProperties(steps: Steps, url: string): Readonly<Record<string, unknown>> | undefined {
  const read = steps.az.run(['rest', '--method', 'get', '--url', url]);
  if (read.status !== 0) return undefined;
  try {
    const properties = (JSON.parse(read.stdout) as { properties?: unknown } | null)?.properties;
    return typeof properties === 'object' && properties !== null ? (properties as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** The API's newest revision, or undefined while Azure names none (or none of the API's shape) or can't be read. */
function newestRevision(steps: Steps, subscription: string): NewestRevision | undefined {
  const app = armProperties(steps, apiUrl(subscription));
  const name = text(app?.latestRevisionName);
  if (!API_REVISION.test(name)) return undefined;
  const revision = armProperties(steps, apiUrl(subscription, `/revisions/${name}`));
  if (revision === undefined) return undefined;
  const containers = (revision.template as { containers?: unknown } | undefined)?.containers;
  const api = (Array.isArray(containers) ? (containers as { name?: unknown; image?: unknown }[]) : []).find(
    (container) => container.name === 'api',
  );
  return {
    name,
    ready: name === text(app?.latestReadyRevisionName),
    image: text(api?.image),
    provisioning: text(revision.provisioningState),
    running: text(revision.runningState),
    active: revision.active === true,
  };
}

/** The running states Azure gives a revision whose replicas couldn't start (the portal shows the second, S174). */
const FAILED_TO_START: ReadonlySet<string> = new Set(['Failed', 'ActivationFailed']);

/** A revision's state in words, for the operator: Azure's own words for each part. */
const revisionState = (found: NewestRevision): string =>
  `${found.name}: ${found.provisioning || 'no provisioning state'}, ${found.running || 'no running state'}, ${found.active ? 'active' : 'not active'}, ${found.ready ? 'the ready one' : 'not the ready one'}`;

/**
 * Once the deployment has succeeded, waits until the API's newest revision runs the new image and is the ready one
 * (AZ7): Azure calls a deployment done before the revision has started, so without this a revision that never starts
 * (S174: the image ahead of its migration) went unseen until CI's release refused. True once it is; false, having said
 * what happened and what to do, when it failed or wasn't ready within the wait.
 */
async function apiServes(steps: Steps, subscription: string, image: string): Promise<boolean> {
  steps.terminal.say(
    `Waiting for ${API_APP}'s revision of the new image to be the ready one (up to ${String((REVISION_READS * REVISION_READ_MS) / 60_000)} minutes: a new replica pulls the image first)...`,
  );
  let last = 'Azure named no revision of the new image';
  for (let read = 0; read < REVISION_READS; read += 1) {
    const found = newestRevision(steps, subscription);
    if (found?.image === image) {
      if (found.ready && found.active && found.provisioning === 'Provisioned') {
        steps.terminal.say(`${API_APP}'s revision ${found.name} runs the new image and is the ready one.`);
        return true;
      }
      // A revision that failed to start never recovers (S174): waiting longer only hides it.
      if (found.provisioning === 'Failed' || FAILED_TO_START.has(found.running)) {
        steps.terminal.say(
          `Deployed, but ${API_APP}'s revision of the new image failed to start (${revisionState(found)}), so the API doesn't serve this release. A failed revision never recovers. Read why in the Azure portal (Container Apps, ${API_APP}, Revisions and replicas, its log). If the database lacked a migration (the API refuses to start ahead of one), run the migration with this image (node deploy/azure/jobs.ts run migrate), then apps --keep-running, which makes a fresh revision, then apps.`,
        );
        return false;
      }
      last = revisionState(found);
    }
    await (steps.sleep ?? sleepFor)(REVISION_READ_MS);
  }
  steps.terminal.say(
    `Deployed, but ${API_APP}'s revision of the new image wasn't the ready one ${String((REVISION_READS * REVISION_READ_MS) / 60_000)} minutes later (${last}), so the API may not serve this release yet: the revision before it serves until it is, if there is one. Look at it in the Azure portal (Container Apps, ${API_APP}, Revisions and replicas, its log); once it reads ready, nothing more is needed, and if it failed, fix the cause and run apps again.`,
  );
  return false;
}

/** The host staging's database server answers at (names.bicep `databaseHost`). */
const hostOf = (server: string): string => `${server}.postgres.database.azure.com`;

/** The way the migrations are read and run, which every apps run needs. */
function migrationsOf(steps: Steps): Migrations {
  if (steps.migrations === undefined) throw new Error("No way to read the database's migrations was given.");
  return steps.migrations;
}

/**
 * Before anything is asked (AZ6): whether the database holds every migration the image brings. Deployed ahead of
 * them, the API refuses to start on the new image and raises a false tamper alarm (S174), so apps is refused unless
 * `--migrate-first` runs the migration with the image first; true when it is to run. A first deploy has no job or
 * server to read yet (its jobs run after it), and `--api-stopped`'s API stays stopped through a restore, whose
 * playbook runs migrate on the new server before starting it.
 */
async function migrationsFirst(
  steps: Steps,
  subscription: string,
  server: string | undefined,
  release: string,
  flags: { readonly apiStopped: boolean; readonly asked: boolean },
): Promise<boolean> {
  const say = (line: string): void => {
    steps.terminal.say(line);
  };
  if (flags.apiStopped) {
    say(
      "The database's migrations aren't checked here: with --api-stopped the API stays stopped, and playbook L runs migrate on the new server before starting it.",
    );
    return false;
  }
  const state =
    server === undefined ? undefined : await migrationsOf(steps).state(subscription, hostOf(server), release);
  if (state === undefined || state.kind === 'no-job') {
    say('No migration job yet, so this is a first deploy: run migrate after it, with the other jobs.');
    return false;
  }
  if (state.kind === 'holds') {
    say(
      `The database on ${String(server)} holds every migration this image brings (migrate's run ${state.run} ran ${state.ran}).${flags.asked ? ' --migrate-first: nothing to run first.' : ''}`,
    );
    return false;
  }
  const why =
    state.kind === 'behind'
      ? `The database on ${String(server)} lacks ${String(state.missing.length)} migration${state.missing.length === 1 ? '' : 's'} this image brings (${state.missing.join(', ')}): migrate's newest successful run there, ${state.run}, ran ${state.ran}.`
      : `Whether the database on ${String(server)} holds every migration this image brings can't be told: ${state.why}.`;
  if (flags.asked) {
    say(`${why} --migrate-first: the migration job runs this image first, before the deployment is sent.`);
    return true;
  }
  throw new Error(
    `${why} Deployed now, the API would start on this image ahead of its database, refuse to start, and raise a false tamper alarm (S174). Run the migration with this image first: run apps again with --migrate-first added (and the same options), which puts this image on the migration job, runs it, and sends the deployment only once it has succeeded, as CI's release does. Nothing was deployed.`,
  );
}

/** `--migrate-first` (AZ6), once everything is asked and checked: the migration job runs the image to success. */
async function runMigrationFirst(steps: Steps, subscription: string, release: string, digest: string): Promise<void> {
  // The partner's rule (Rule Book §1.9): a change to the database is confirmed before it is made, not after.
  steps.terminal.say(
    `--migrate-first: the migration job will run commit ${release}'s migrations on the database now, before the deployment's own what-if. A migration can't be undone; the API keeps its build until the deployment.`,
  );
  // Unattended, the plan says so and runs nothing; the deploy runs it, the partner's approval of that plan its confirmation.
  if (steps.unattended?.mode === 'plan') return;
  if (steps.unattended === undefined && !yes(await steps.terminal.ask('Run the migration now? [y/N] '))) {
    throw new Cancelled();
  }
  steps.terminal.say(
    "Running the migration with this image first (a release's first half: migrate updated to it, run, and waited for)...",
  );
  await migrationsOf(steps).runFirst(subscription, release, digest);
  steps.terminal.say(
    "The migration has run. If the what-if is now declined, the database holds this image's migrations while the API stays on its build: run apps again soon.",
  );
}

/**
 * `--migrate-first`'s run once everything is checked (AZ6). Unattended (AZ5) a migration can't be undone, so the
 * approved what-if is held to before it runs, not after: false, having said so, when it no longer is.
 */
async function migratedFirst(
  steps: Steps,
  subscription: string,
  image: { readonly release: string; readonly digest: string },
  values: Readonly<Record<string, string>>,
): Promise<boolean> {
  if (steps.unattended?.mode === 'deploy' && !stillApproved(steps, subscription, 'apps', values)) {
    steps.terminal.say('The migration did not run, and apps was not sent.');
    return false;
  }
  await runMigrationFirst(steps, subscription, image.release, image.digest);
  return true;
}

/** Stops apps, before anything is sent, while the vault lacks a secret the apps read, saying which run brings it. */
/** A secret a service issues and a person pastes, which no secrets run can make (B2-6). */
const isIssued = (name: string): boolean => VAULT_SECRETS[name]?.source === 'issued';

function refuseMissingSecrets(missing: readonly string[], disabled: readonly string[]): void {
  // AG10: alone, it needs no issued secret, only the run that creates it.
  if (missing.length === 1 && missing[0] === MACHINE_CONFIG) {
    throw new Error(
      `The vault has no ${MACHINE_CONFIG}, so no Zitadel copy could start and the API refuses its machine IDs: run secrets --keys first, then apps again.`,
    );
  }
  if (missing.length > 0 && !missing.some(isIssued)) {
    throw new Error(
      `The vault doesn't hold ${missing.join(', ')} yet, or holds it disabled, which the API, the login pages or Zitadel read, so they couldn't start: run ${secretsRunFor(missing, disabled)}, which makes them, then apps again (by Approve, the plan's secrets step does). Nothing was deployed.`,
    );
  }
  if (missing.length > 0) {
    throw new Error(
      `The vault doesn't hold ${missing.join(', ')} yet, or holds it disabled, which the API or the login pages read, so they couldn't start. Get each issued one from Zitadel, then run ${secretsRunFor(missing, disabled)} (Azure.md, "Sign-in" and "Email"); that run copies the email key too, makes the login pages' cookie key if the vault lacks it, and writes none (off) for any of our login ID lists the vault lacks. A new environment, where Zitadel doesn't run yet, needs its first apps without sign-in (Carry-Forward.md). Nothing was deployed.`,
    );
  }
}

/**
 * AZ29: whether Zitadel moves to another version, which its setup must reach before the apps roll (`zitadel start`
 * runs no migrations; S190, sign-up and new organisations failed between the two). Nothing on a first deploy, whose
 * jobs run after it, or when its app already runs the pinned image.
 */
async function zitadelMoves(
  steps: Steps,
  subscription: string,
): Promise<{ readonly from: string; readonly to: string } | undefined> {
  if (steps.zitadel === undefined) throw new Error("No way to read Zitadel's version was given.");
  const to = await steps.zitadel.pinned();
  const from = await steps.zitadel.running(subscription);
  if (from === undefined || from === to) return undefined;
  const problem = zitadelBackwards(from, to);
  if (problem !== undefined) throw new Error(problem);
  steps.terminal.say(
    `Zitadel moves from ${from} to ${to}: its setup job runs the new version first, and the apps roll only once it has succeeded.`,
  );
  return { from, to };
}

/** A Zitadel image's version (`:v4.20.3@`), as numbers to compare, or undefined for a tag that isn't one. */
const zitadelVersionOf = (image: string): readonly number[] | undefined =>
  /:v(\d+)\.(\d+)\.(\d+)@sha256:/.exec(image)?.slice(1).map(Number);

/**
 * AZ29: why Zitadel can't move from `from` to `to`, or nothing: a version older than the one running (its setup has
 * already moved the database on, and an older `start` on it is a roll-back Zitadel doesn't offer), or either version
 * unreadable, so which way it moves can't be told. Each is a person's call, never the tool's.
 */
function zitadelBackwards(from: string, to: string): string | undefined {
  const [was, will] = [zitadelVersionOf(from), zitadelVersionOf(to)];
  const name = (image: string): string => /:(v[^@]+)@/.exec(image)?.[1] ?? image;
  if (was === undefined || will === undefined) {
    return `Zitadel's versions (${name(from)} running, ${name(to)} pinned) can't be told apart as older or newer, so its setup wasn't run: pin a released version (vX.Y.Z) in staging.apps.bicepparam. Nothing was run or deployed.`;
  }
  const index = will.findIndex((part, at) => part !== was[at]);
  if (index === -1 || (will[index] ?? 0) > (was[index] ?? 0)) return undefined;
  return `The pinned Zitadel ${name(to)} is older than ${name(from)}, which Zitadel runs: its setup has moved the database on, and Zitadel offers no way back, so neither its setup nor the apps were sent. Pin ${name(from)} or newer in staging.apps.bicepparam; a real roll-back is a restore (playbook L). Nothing was run or deployed.`;
}

/**
 * AZ29: Zitadel's setup at the new version, once everything is asked and checked. Confirmed first (Rule Book §1.9:
 * it changes Zitadel's database); unattended, the plan runs nothing, and the deploy holds the approved what-if
 * first unless the migration already did (`held`). False, having said so, when it no longer holds.
 */
async function setUpFirst(
  steps: Steps,
  subscription: string,
  { from, to }: { readonly from: string; readonly to: string },
  { values, held }: { readonly values: Readonly<Record<string, string>>; readonly held: boolean },
): Promise<boolean> {
  if (steps.unattended?.mode === 'plan') return true;
  if (steps.unattended?.mode === 'deploy' && !held && !stillApproved(steps, subscription, 'apps', values)) {
    steps.terminal.say("Zitadel's setup did not run, and apps was not sent.");
    return false;
  }
  if (
    steps.unattended === undefined &&
    !yes(await steps.terminal.ask("Run Zitadel's setup at the new version now? [y/N] "))
  ) {
    throw new Cancelled();
  }
  await steps.zitadel?.runFirst(subscription, to, from);
  return true;
}

/**
 * What runs before the deployment is sent, in this order: the migration (AZ6), then Zitadel's setup at its new
 * version (AZ29). False, having said why, when either stopped short.
 */
async function firstRuns(
  steps: Steps,
  subscription: string,
  first: {
    readonly runFirst: boolean;
    readonly upgrade: { readonly from: string; readonly to: string } | undefined;
    readonly image: { readonly release: string; readonly digest: string };
    readonly values: Readonly<Record<string, string>>;
  },
): Promise<boolean> {
  const { runFirst, upgrade, image, values } = first;
  if (runFirst && !(await migratedFirst(steps, subscription, image, values))) return false;
  return upgrade === undefined || setUpFirst(steps, subscription, upgrade, { values, held: runFirst });
}

/** The login pages' pinned image, when it is our build of Zitadel's, checked as the app's is (login-image.ts). */
function confirmLoginImage(steps: Steps, images: Images): void {
  if (steps.loginImage === undefined) throw new Error('No way to read the pinned login image was given.');
  checkLoginImage(
    steps.loginImage(),
    (login, at, signer) => images.verify(login, at, signer),
    (line) => {
      steps.terminal.say(line);
    },
  );
}

async function deployApps(
  steps: Steps,
  {
    commit,
    keepRunning,
    loadRun,
    loadDatabase,
    server,
    apiStopped,
    migrateFirst,
  }: Omit<Extract<Request, { command: 'apps' }>, 'command'>,
): Promise<number> {
  const images = steps.images;
  if (images === undefined) throw new Error('No way to find the image was given.');
  const subscription = await confirmSubscription(steps);
  confirmBicep(steps);
  const served = generationServer(steps, subscription, 'apps', server).server;
  if (loadRun) {
    confirmLoadServer(steps, subscription, loadDatabase);
    confirmJobsIdentity(steps, subscription);
  }
  // Before anything else is asked: the API reads its client secret from the vault, the login pages their cookie key.
  // A disabled one counts as missing: the API couldn't read it either (the confirmation review).
  const listed = secretsInVault(steps, subscription, vaultIn(steps, subscription));
  // Planned behind the plan's own secrets --keys, only the issued ones it can't make count (S204 release).
  const lacking = issuedMissing(listed.filter((each) => each.enabled).map((each) => each.name));
  refuseMissingSecrets(
    steps.unattended?.mode === 'plan' && steps.unattended.secretsFirst === true ? lacking.filter(isIssued) : lacking,
    listed.filter((each) => !each.enabled).map((each) => each.name),
  );
  const records = await carriedRecords(steps, subscription);
  const release = commit ?? (await images.latestCommit());
  if (!COMMIT.test(release)) throw new Error(`GitHub gave ${release} as main's newest commit, which isn't one.`);
  confirmCheckoutIs(steps, release);
  const digest = await images.digestOf(release);
  if (!DIGEST.test(digest)) throw new Error(`ghcr.io gave ${digest} as the image's digest, which isn't one.`);
  const image = `${IMAGE_REPOSITORY}@${digest}`;
  steps.terminal.say(`The image for commit ${release}:\n  ${image}`);
  steps.terminal.say('Checking it was signed by CI on main at that commit, with its SBOM...');
  const outcome = images.verify(image, release);
  if (!outcome.verified) {
    throw new Error(`The image was refused (${outcome.reason}), so nothing was deployed:\n${outcome.detail}`);
  }
  steps.terminal.say('Verified.');
  confirmLoginImage(steps, images);
  const runFirst = await migrationsFirst(steps, subscription, served, release, {
    apiStopped: apiStopped === true,
    asked: migrateFirst === true,
  });
  const upgrade = await zitadelMoves(steps, subscription);
  const loadDigest = loadRun ? await verifiedLoadImage(steps, images, release) : '';
  steps.terminal.say(
    keepRunning
      ? 'Each app will keep one replica running, billed, until apps runs again without --keep-running.'
      : 'Each app will scale to zero while nothing uses it.',
  );
  steps.terminal.say('Zitadel keeps the address it is first set up with, so type the two hosts as they will stay.');
  const { authHost, appHost } = await askHosts(steps);
  const adminEmail = await answer(steps, 'adminEmail', "Zitadel's first admin's address: ");
  if (!EMAIL.test(adminEmail)) throw new Error("That isn't an email address: nothing was deployed.");
  const apiClientId = (
    await answer(steps, 'apiClientId', "The API's client ID in Zitadel (its app's page shows it): ")
  ).trim();
  if (!CLIENT_ID.test(apiClientId)) {
    throw new Error("That isn't a client ID (1 to 255 visible characters, no spaces): nothing was deployed.");
  }
  const values = {
    [APP_VARIABLES.digest]: digest,
    [APP_VARIABLES.release]: release,
    [APP_VARIABLES.authHost]: authHost,
    [APP_VARIABLES.appHost]: appHost,
    [APP_VARIABLES.adminEmail]: adminEmail,
    [APP_VARIABLES.apiClientId]: apiClientId,
    [APP_VARIABLES.minReplicas]: keepRunning ? '1' : '0',
    [APP_VARIABLES.addPasskeyHost]: addPasskeyHostOf(steps.env, authHost),
    [LOAD_VARIABLES.run]: loadRun ? 'true' : 'false',
    [LOAD_VARIABLES.digest]: loadDigest,
    [LOAD_VARIABLES.database]: loadDatabaseHostOf(loadDatabase),
    [RECORDS_VARIABLE]: records,
  };
  checkPolicy(steps, values);
  if (!(await firstRuns(steps, subscription, { runFirst, upgrade, image: { release, digest }, values }))) return 1;
  if (!(await sendApps(steps, subscription, values, apiStopped === true))) return 1;
  return afterApps(steps, subscription, { image, keepRunning, loadRun, apiStopped: apiStopped === true });
}

/** What follows a deployment that went: what Azure left, the API's new revision waited for, then what comes next. */
async function afterApps(
  steps: Steps,
  subscription: string,
  sent: {
    readonly image: string;
    readonly keepRunning: boolean;
    readonly loadRun: boolean;
    readonly apiStopped: boolean;
  },
): Promise<number> {
  const { image, keepRunning, loadRun, apiStopped } = sent;
  const appsLeft = sayWhatIsDeployed(steps, subscription, loadRun);
  // A stopped API (--api-stopped) starts no revision until playbook L starts it; a load run's jobs app stays until it serves.
  if (!apiStopped && !(await apiServes(steps, subscription, image))) return 1;
  await removeLeftJobsApp(steps, subscription, appsLeft, loadRun);
  steps.terminal.say("A public door answers once its host's DNS records point at the environment (G3b).");
  // Most deploys need no job (S21): only a first one needs all four.
  steps.terminal.say(
    'On a first deploy, run the four jobs next, in order (deploy/azure/jobs.ts). Later, run migrate when a release adds a migration, and zitadel-setup when Zitadel moves to a new version.',
  );
  if (keepRunning) {
    steps.terminal.say('Each app now keeps one replica running, billed: run apps without --keep-running to stop it.');
  }
  const deadMen = whatAppsMeansForDeadMen(deadMenOn(steps, subscription), keepRunning);
  if (deadMen !== undefined) steps.terminal.say(deadMen);
  return 0;
}

export async function deploy(request: Request, steps: Steps): Promise<number> {
  switch (request.command) {
    case 'foundation':
      return deployFoundation(steps, request.loadSize, request.alwaysOn, request.server);
    case 'secrets':
      return deploySecrets(steps, request.plan, request.server);
    case 'apps':
      return deployApps(steps, request);
    case 'alerts':
      return checkAlerts(steps);
    case 'dns':
      return checkDns(steps);
    case 'certificates':
      return deployCertificates(steps);
    case 'access':
      return deployAccess(steps);
    case 'console':
      return deployConsole(steps, request.mode);
  }
}

/**
 * The real reading and running of the migrations (AZ6). Both modules import this one, so each is loaded only when
 * used, once this one is whole: a static import would run their top level before this file's constants exist.
 */
function realMigrations(az: Az, say: (line: string) => void): Migrations {
  const history = realHistory();
  return {
    state: async (subscription, host, commit) =>
      (await import('./migration-state.ts')).migrationState(az, history, subscription, host, commit),
    runFirst: async (subscription, commit, digest) => {
      const { migrateFirst, realTemplates } = await import('./release.ts');
      const steps = {
        az,
        history,
        say,
        now: () => new Date(),
        sleep: (ms: number) => sleepFor(ms),
        templates: realTemplates,
      };
      await migrateFirst(steps, subscription, commit, digest);
    },
  };
}

/** The real Zitadel version reading and setup run (AZ29), loaded when used as the migrations' are. */
function realZitadel(az: Az, say: (line: string) => void): ZitadelSetup {
  let module: typeof import('./zitadel-upgrade.ts') | undefined;
  const loaded = async () => (module ??= await import('./zitadel-upgrade.ts'));
  return {
    pinned: async () => (await loaded()).pinnedZitadelImage(),
    running: async (subscription) => (await loaded()).runningZitadelImage(az, subscription),
    runFirst: async (subscription, image, from) => {
      await (
        await loaded()
      ).runSetupFirst(
        { az, say, now: () => new Date(), sleep: (ms: number) => sleepFor(ms) },
        subscription,
        image,
        from,
      );
    },
  };
}

/** Whether nothing GitHub publishes now could break a pull, by the refresher's own check (a removed range alone passes). */
function rangesCurrent(): boolean {
  const done = spawnSync(process.execPath, [path.join(AZURE_DIR, 'github-ranges.ts')], {
    stdio: 'inherit',
    windowsHide: true,
  });
  return done.status === 0;
}

/** The real steps a deploy runs with, at a terminal or (infra.ts) in CI. */
export function realSteps(terminal: Terminal, az: Az): Steps {
  return {
    terminal,
    az,
    migrations: realMigrations(az, (line) => {
      terminal.say(line);
    }),
    zitadel: realZitadel(az, (line) => {
      terminal.say(line);
    }),
    policy: (values) => policyCheck(values),
    alerts: (part, subscription, values) => plannedAlerts(part, subscription, values),
    rangesCurrent,
    now: () => new Date(),
    images: realImages(),
    dns: realDns(),
    checkout: () => realCheckout(),
    loginImage: () => pinnedLoginImage(),
    env: process.env,
  };
}

export async function main(
  argv: readonly string[],
  isTerminal: boolean = process.stdin.isTTY && process.stdout.isTTY,
  say: (line: string) => void = console.log,
): Promise<number> {
  let request: Request;
  try {
    request = parseArguments(argv);
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    say(`${error.message}\n${USAGE}`);
    return 2;
  }
  if (!isTerminal) {
    say(
      "Run this in your own terminal window (on Windows, Windows Terminal or PowerShell; Git Bash's window doesn't pass the keyboard through): it asks for passwords with the typing hidden, and nothing here should be piped.",
    );
    return 1;
  }
  try {
    return await deploy(request, realSteps(realTerminal(), realAz()));
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    say(error.message);
    return 1;
  }
}

// Not a top-level await (S187): apps loads migration-state.ts and release.ts when it needs them, and both import this
// file; a dynamic import waits for this module to finish loading, which a top-level await holds until main ends, so
// Node found the wait unsettled and exited before anything was sent. Started this way, the module is loaded at once.
if (import.meta.main) {
  void main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
