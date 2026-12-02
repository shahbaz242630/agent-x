// What our schema is allowed to look like (ADR-005 §6, §8, §9): which tables
// may stand outside the tenant walls and what the app may do to them, what it
// may do in the audit trails' schemas, and the foreign keys that must stay.
//
// **It lives in the product, not in tooling, because two readers need it and
// they must never hold different lists** (the A3c-2 lesson):
//
// - CI-06 checks a freshly migrated database against it on every run
//   (tooling/checks/database-schema.db.test.ts, through @agentx/testing's
//   schemaProblems), as the migration role, on Postgres 16 and 18;
// - the live schema guard checks the **running** database against it, as the
//   app role, at start-up and on every anchor check (A3e-1b). The database is
//   what an owner-level attacker controls, so the expectation has to travel in
//   the image CI signs and the deploy verifies — never in the database itself.
//
// A table is listed under `globalTables` only with a reason and its exact
// columns, so a new global table, or a new column on one, is always a reviewed
// change to this file (SEC-TEN-08). An entry for a table that no longer exists
// fails CI-06, so the list can't go stale; the same holds for the append-only
// exceptions, the fill-in tables and the required foreign keys.

import { IDEMPOTENCY_RETENTION_DAYS } from './idempotency.ts';

/** The rights on a table's rows the app role can be allowed. */
type RowRight = 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE';

/** A table with no org_id and no row-level security, allowed by name (ADR-005 §6). */
interface GlobalTable {
  /** Why it can't be a tenant table. */
  readonly reason: string;
  /** Every column it has, exactly: a new column is a reviewed entry (SEC-TEN-08). */
  readonly columns: readonly string[];
  /**
   * Every right the app role may hold on it, on the whole table or any of its
   * columns: nothing it needn't do, since no tenant wall stands behind a
   * global table (B1d-1). Named for every global table outside the
   * append-only schemas; inside them, which their own rule holds, only to
   * narrow it, as for a table the app only reads (PL-57; CI-06 checks both).
   */
  readonly appMay?: readonly RowRight[];
  /**
   * The only columns the app may UPDATE, each granted on its own (B2-1): a
   * table the app changes in part only, such as a session's cookie hash, and
   * never in who or what it is about. UPDATE is then left out of `appMay`,
   * and a grant of UPDATE on the whole table, or on any other column, is a
   * problem to CI-06 and the live guard alike.
   */
  readonly appMayUpdate?: readonly string[];
}

/**
 * A foreign key the running database must still hold, validated (B1d-1): one a
 * check reaching across organisations rests on, which the owner could drop or
 * switch off without touching a row.
 */
interface RequiredForeignKey {
  /** Why it matters: what could happen without it. */
  readonly reason: string;
  /** The table it runs from, by schema-qualified name as Postgres quotes it. */
  readonly table: string;
  /** Its columns, in order. */
  readonly columns: readonly string[];
  /** The table it points at, named the same way. */
  readonly references: string;
  /** The columns it points at, in the same order. */
  readonly referencedColumns: readonly string[];
}

/** A tenant table the app adds rows to and reads, and changes only in the columns named. */
interface FillInTable {
  /** Why the app needs no more: what a row deleted, or another column changed, would allow. */
  readonly reason: string;
  /** Exactly the columns the app is granted UPDATE on, each on its own (CI-06 checks it); none: rows are only added. */
  readonly columns: readonly string[];
  /**
   * When the app may also delete a row (B1e): once its `column` is `days` whole
   * days old, and never before. The column is a timestamptz NOT NULL the app
   * can't change; a restrictive DELETE policy named `retention` holds the rule,
   * reading `column < now() - make_interval(days => days)` exactly (CI-06 and
   * the live guard check both). Without it, the app never deletes.
   */
  readonly sweptAfter?: { readonly column: string; readonly days: number };
}

/**
 * A unique index that holds only where its condition does (E2-1a): one the
 * policy lists exactly, since any other partial key enforces nothing outside
 * its condition and is refused by CI-06 and the live guard alike.
 */
interface PartialUniqueIndex {
  /** Why it is partial, and what it still holds. */
  readonly reason: string;
  /** The table it is on, by schema-qualified name as Postgres quotes it. */
  readonly table: string;
  /** Its name. */
  readonly name: string;
  /** Its key columns, in order. */
  readonly columns: readonly string[];
  /**
   * Its condition exactly as Postgres prints it (`pg_get_expr` of `indpred`),
   * brackets and all. Name only columns and pg_catalog's own: a name from our
   * schemas prints qualified for CI-06 but may not on the app's search path,
   * and the live guard would then raise a false alarm.
   */
  readonly predicate: string;
}

export interface SchemaPolicy {
  /**
   * The global tables, by schema-qualified name as Postgres quotes it
   * (`schema.table`). Every other table is a tenant table.
   */
  readonly globalTables: Readonly<Record<string, GlobalTable>>;
  /**
   * Tables on no other list here, each of which no release drops or renames: every other table's absence is
   * named by its list. Gone, or moved, is the alarm at once.
   */
  readonly tablesThatStay: readonly string[];
  /** Schemas whose tables the app role may only add to and read, such as the audit trail (SEC-EVD-01). */
  readonly appendOnlySchemas: readonly string[];
  /**
   * Tables in those schemas that the app may also change, by name, each with
   * its reason: a row the app locks and moves on, such as a chain head.
   */
  readonly appendOnlyExceptions: Readonly<Record<string, string>>;
  /**
   * Tenant tables in those schemas that the app may only read, by name, each
   * with its reason (PL-57): rows only another role adds, such as the
   * operator's signatures. Narrower than their schema's rule, so an INSERT
   * given to the app is drift to CI-06 and the live guard alike.
   */
  readonly appReadsOnly: Readonly<Record<string, string>>;
  /**
   * Tenant tables outside those schemas that the app may add rows to and read,
   * and change only in the columns listed, never DELETE (but past a retention
   * its entry names, `sweptAfter`), by schema-qualified
   * name as Postgres quotes it: a row filled in once after it is added, such as
   * an idempotency key's result. Any other tenant table allows every row right.
   */
  readonly fillInTables: Readonly<Record<string, FillInTable>>;
  /**
   * Foreign keys that must be there, validated, with their
   * reasons. CI-06 checks each against the migrations; the live schema guard
   * checks the running database still holds it.
   */
  readonly requiredForeignKeys: readonly RequiredForeignKey[];
  /**
   * The only unique indexes that may be partial, each with its reason: its
   * table, name, key columns and condition must all be as listed (E2-1a).
   */
  readonly partialUniqueIndexes: readonly PartialUniqueIndex[];
  /**
   * Every right the operator's command's own role holds (PL-57, 0079), exactly:
   * `<privilege> on <object>`, the object as the live guard names it (`schema
   * audit`, `audit.events`, `column audit.heads.seq`, `this database`). One
   * more is a right no command needs; one fewer, a command that fails. CI-06
   * holds the migrations to it, and the live guard the running database.
   */
  readonly operatorRights: readonly string[];
}

export const SCHEMA_POLICY: SchemaPolicy = {
  // The person-level access log, and each organisation's audit chain and its head.
  tablesThatStay: ['access.requests', 'audit.events', 'audit.heads'],
  globalTables: {
    'directory.orgs': {
      reason:
        "The directory's list of organisations (ADR-005 §6): IDs only, read by work that runs across organisations (the anchor check, the retention sweeps) before it works inside each one's withTenant",
      // Its chain's shard in the anchors' store beside it (0082, PL-65 PR4): worked out by Postgres, written by nothing.
      columns: ['org_id', 'anchor_shard'],
      // Added with its organisation and read; an entry changed or deleted
      // would be an organisation no anchor check or sweep reaches.
      appMay: ['SELECT', 'INSERT'],
    },
    'directory.members': {
      reason:
        "The directory's list of who belongs where (ADR-005 §6, B4-1): IDs only, a person's organisations and their membership in each, found at sign-in before any organisation is known; the membership itself is read and verified inside that organisation's withTenant",
      columns: ['user_id', 'org_id', 'membership_id'],
      // Added with its membership and read; an entry changed could point a
      // person at another's membership (which its signed state then refuses),
      // and one deleted would hide an organisation from its own member.
      appMay: ['SELECT', 'INSERT'],
    },
    'directory.invites': {
      reason:
        "The directory's list of invitation tokens (ADR-005 §6, B4-3): a token's SHA-256, never the token, with its organisation and invitation, found on accepting before any organisation is known; the invitation itself is read and verified inside that organisation's withTenant",
      columns: ['token_hash', 'org_id', 'invitation_id'],
      // Added as its invitation opens, and read; an entry changed could point
      // a token at another invitation (which its email check then refuses),
      // and one deleted would leave an open invitation no one can accept.
      appMay: ['SELECT', 'INSERT'],
    },
    'directory.instructions': {
      reason:
        "The directory's list of instructions handed to the partner (ADR-005, ADR-007 §7 step 6, Phase 4 B3): an instruction's ID and its organisation, added in the hand-off's Tx A, so a partner's event naming only our ID finds its organisation before any is known; the instruction itself is read inside that organisation's withTenant",
      // The consent it pays under (0063, E1b): a message naming the consent alone finds its payments.
      columns: ['instruction_id', 'org_id', 'account_consent_id'],
      // Added with its instruction, and read; an entry changed would route a
      // partner's event to an organisation with no such instruction (which then
      // finds none), and one deleted would leave its events unrouted (alerted).
      appMay: ['SELECT', 'INSERT'],
    },
    'directory.agent_keys': {
      reason:
        "The directory's list of agent keys (ADR-005 §6, ADR-011 §1, C1-1): a key's ID and its organisation, found when a request carries the key, before any organisation is known; the key itself is read and verified inside that organisation's withTenant",
      columns: ['key_id', 'org_id'],
      // Added as its key is issued, and read; an entry changed would place a
      // key in an organisation that has no such key (which then finds none),
      // and one deleted would leave a key no request can be placed with.
      appMay: ['SELECT', 'INSERT'],
    },
    'directory.holds_waiting': {
      reason:
        "Integrity holds that couldn't be recorded yet (0069, ADR-005 §6, 4D2e D5): an organisation's ID, the type and ID of the record found, and how the tampering showed, so a second process, or the same one after a restart, knows of one and names what clearing must check; each process's poll runs across organisations, before any is chosen. The hold itself is a signed state in that organisation's log. Stated trades: the app role can see which organisations have a hold waiting, and on which record's ID; and one foothold as the app role can hold every organisation, as a row forged really sets the hold. No payment passes because of a row, each hold set from one raises the integrity alarm, and each clear needs an investigation and a passkey",
      columns: ['org_id', 'subject_type', 'object_id', 'reason'],
      // Added when a hold can't be recorded, read, and deleted with the hold's own event. One deleted is seen by the
      // processes holding it. Changed: never needed.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
    },
    'directory.org_work': {
      reason:
        "Which organisation has work of which kind (0072, ADR-005 §6, 4D2e D6): an organisation's ID, a job's name and a time, filled by deferred triggers as the work's own row commits, because the question comes before any organisation is chosen. A row chooses when to look and nothing is believed from it: the job reads and acts inside withTenant. Stated trade: the app role can see which organisation has work of which kind and when",
      columns: ['org_id', 'job', 'due_at', 'marks'],
      // A row forged only causes a visit; one deleted is found again within the hour.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['due_at', 'marks'],
    },
    'mandates.allowed_currencies': {
      reason:
        "The deployment's currencies (ADR-006 §1, ADR-010; Phase 2 B1): AED in the Pilot, the same for every organisation, which a mandate version's currency must be one of",
      columns: ['code'],
      // Read only: a currency is added by a migration, never by the app.
      appMay: ['SELECT'],
    },
    'identity.session_emails': {
      reason:
        "A session's verified email address (ADR-003 §5, B4-4a), encrypted, for an invitation to be matched against; it belongs to the person's session, which belongs to no organisation, and goes with it",
      columns: ['session_id', 'email_ciphertext', 'email_key_version'],
      // Added as the session opens, and read; it goes with its session (the
      // key's cascade). A changed address could accept another's invitation.
      appMay: ['SELECT', 'INSERT'],
    },
    'access.person_requests': {
      reason:
        "A signed-in person's request that names no organisation they are verified in (decision 26, ADR-005 §6): no organisation's activity log may hold it, so a header can't write into another's. Append-only (its schema's rule), the IP and location kept in-country as clues",
      columns: [
        'id',
        'recorded_at',
        'user_id',
        'claimed_org',
        'method',
        'route',
        'path_ids',
        'status',
        'reason',
        'correlation_id',
        'duration_ms',
        'ip',
        'country',
        'city',
        'time_zone',
        'time_zone_from',
      ],
    },
    'identity.user_contacts': {
      reason:
        "A person's name and verified email address, encrypted (decision 25, E10d), for the audit log to name them when the login service can't: a person belongs to no one organisation, and is named the same in each of theirs",
      columns: [
        'user_id',
        'name_ciphertext',
        'name_key_version',
        'email_ciphertext',
        'email_key_version',
        'updated_at',
      ],
      // Added at a first sign-in and refreshed at each later one; kept for the
      // log (partner, S122: never deleted by the app). Moving a row to another
      // person would name them for someone else's actions.
      appMay: ['SELECT', 'INSERT'],
      appMayUpdate: ['name_ciphertext', 'name_key_version', 'email_ciphertext', 'email_key_version', 'updated_at'],
    },
    'identity.users': {
      reason:
        "The people who sign in (ADR-003 §5, ADR-005 §6), by the login service's issuer and subject: a person can belong to several organisations, and is found at sign-in before any is known",
      columns: ['id', 'issuer', 'subject', 'created_at', 'sessions_ended_at', 'mac', 'mac_key_version'],
      // Made at the first sign-in and read; a user changed or deleted would
      // move or orphan every membership and event pointing at them. Only when
      // their sessions were last all ended moves on (0098, AG10), which a
      // sign-in made before it can't get past. A person's MAC is written once,
      // as they are added, and never changed (0108, S207).
      appMay: ['SELECT', 'INSERT'],
      appMayUpdate: ['sessions_ended_at'],
    },
    'identity.sessions': {
      reason:
        "The console's server-side sessions (ADR-003 §5-§7): opened at sign-in, before any organisation is known, and a person's sessions are ended together across all of theirs. It keeps the MAC of its last use with its cookie's hash, with a key the database never holds, and that key's version (0111, S207 GM-4): a last use moved by anyone without the app's keys ends the session",
      columns: [
        'id',
        'user_id',
        'cookie_hash',
        'idp_session_id',
        'auth_time',
        'amr',
        'created_at',
        'last_seen_at',
        'ends_at',
        'mac',
        'mac_key_version',
        'last_use_mac',
        'last_use_mac_key_version',
      ],
      // Opened, read and ended; changed only in its cookie ID (rotated, its
      // MAC made again with it: 0100) and its last-seen time (its MAC made
      // again with it: 0111), never moved to another person, nor what it
      // proved or when it ends.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: [
        'cookie_hash',
        'last_seen_at',
        'mac',
        'mac_key_version',
        'last_use_mac',
        'last_use_mac_key_version',
      ],
    },
    'identity.login_flows': {
      reason:
        "The sign-in flows under way (ADR-003 §5, B2-3a): each browser's state, nonce and PKCE verifier until it returns from the login service, before anyone is known",
      columns: [
        'cookie_hash',
        'state',
        'nonce',
        'verifier',
        'return_to',
        'created_at',
        'ends_at',
        'step_up_challenge_id',
        // The network a sign-in came from, counted against its cap (S206 V8, 0106); never in a log line.
        'network_key',
      ],
      // Added, and taken once (deleted as it is read); never changed.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
    },
    'identity.step_up_challenges': {
      reason:
        "Step-up challenges (ADR-003 §8-§9, B3-1): a person's fresh sign-in bound to one pending change in their own session, which belongs to no organisation",
      columns: [
        'id',
        'session_id',
        'user_id',
        'action',
        'change_hash',
        'nonce',
        'created_at',
        'ends_at',
        'verified_at',
        'auth_time',
        'amr',
        'idp_session_id',
        'id_token_hash',
        'mac',
        'mac_key_version',
      ],
      // Added, read and consumed (deleted as it is read); changed only to
      // record its evidence, with its MAC made again over it (0100), never in
      // what it is for or whose it is.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['verified_at', 'auth_time', 'amr', 'idp_session_id', 'id_token_hash', 'mac', 'mac_key_version'],
    },
    'identity.passkey_additions': {
      reason:
        "A passkey added inside Agent X under way (SA6, B6-3d): a person's own sign-in method, added after a passkey step-up of their own session, which belongs to no organisation",
      columns: [
        'id',
        'session_id',
        'user_id',
        'state',
        'token_ciphertext',
        'token_key_version',
        'ticket_hash',
        'passkey_id',
        'created_at',
        'ends_at',
      ],
      // Added, moved on through its states and deleted; never moved to another person or session. Its token is only
      // ever taken out, as the key is confirmed.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['state', 'token_ciphertext', 'token_key_version', 'ticket_hash', 'passkey_id', 'ends_at'],
    },
    'notifications.outbox': {
      reason:
        "Notices waiting to be sent (ADR-003 §10, ADR-005 §8's job queue; B5-1a): the sender takes the due ones across every organisation, each row naming its own",
      columns: [
        'id',
        'org_id',
        'recipient_user_id',
        'kind',
        'membership_id',
        'role',
        'created_at',
        'attempts',
        'next_attempt_at',
        'sent_at',
        'given_up_at',
        'last_failure',
        // B6-1b (0023): a registered contact, or all of them, as the recipient; what it's about.
        'recipient_contact_id',
        'to_contacts',
        'about_id',
        // S206 V4 (0104): its seal as queued and as it ended, with a key the database never holds.
        'mac',
        'mac_key_version',
        'end_mac',
        'end_key_version',
        // True only for the rows 0104 found, which its checks let stand with no seal; never written by the app.
        'before_seals',
      ],
      // Added, read, and deleted once done and past its retention; changed
      // only in its tries and outcome, and its end's seal, never in whom or what it tells of.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: [
        'attempts',
        'next_attempt_at',
        'sent_at',
        'given_up_at',
        'last_failure',
        // S206 V4 (0104): the end's seal. The queued seal is written once, as it is added (0113 took back its UPDATE).
        'end_mac',
        'end_key_version',
      ],
    },
    'security.events': {
      reason:
        'Failed sign-ins and rate-limit hits with the client IP (ADR-005 §6, ADR-011 §7): they happen before any organisation is known, and the address is kept in-country, here alone',
      columns: [
        'id',
        'kind',
        'reason',
        'ip',
        'user_id',
        'window_start',
        'count',
        'created_at',
        'mac',
        'mac_key_version',
        'before_macs',
      ],
      // Added, read, and deleted once past the retention the config names;
      // never changed, so a count once written stands (0113 took back the
      // MAC's UPDATE once the S206 V6 pass was gone).
      appMay: ['SELECT', 'INSERT', 'DELETE'],
    },
    'security.partner_event_evidence': {
      reason:
        "The partner's refused messages kept as security evidence (0063, SEC-PTR-01): refused before any organisation is known, the body encrypted, the address kept in-country, here alone",
      columns: [
        'id',
        'reason',
        'ip',
        'body_ciphertext',
        'body_key_version',
        'body_bytes',
        'received_at',
        'mac',
        'mac_key_version',
        'before_macs',
      ],
      // Added (the first few an hour per address), read, and deleted once past the security events' retention; never
      // changed (0113 took back the MAC's UPDATE once the S206 V6 pass was gone).
      appMay: ['SELECT', 'INSERT', 'DELETE'],
    },
    'provider_events.inbox': {
      reason:
        "The partner's verified messages (0063, ADR-007 §12, SEC-PTR-03): a message arrives before any organisation is known; one row a message, so a replay adds nothing, routed to its organisation, or none where its reference is unknown",
      columns: [
        'id',
        'partner',
        'dedupe_key',
        'event_type',
        'reference_kind',
        'reference',
        'org_id',
        'received_at',
        'taken_at',
        'attempts',
        'body_ciphertext',
        'body_key_version',
      ],
      // Added, taken once by the bank check, and deleted past the security events' retention: a message is a nudge.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['taken_at', 'attempts'],
    },
    'fake_partner.event_keys': {
      reason:
        "The fake partner's own signing key for its messages (0063, E1b): one a partner, made by the API when first needed so none sits in the code; the real partner's keys come with Phase 5",
      columns: ['partner', 'key', 'created_at'],
      // Added once and read; never changed or deleted, so a message signed under it still verifies.
      appMay: ['SELECT', 'INSERT'],
    },
    'migrations.applied': {
      reason:
        'The migration ledger (runMigrations): one row per applied file, written only by the migration role at deploy time, never by the app',
      columns: ['name', 'checksum', 'applied_at'],
      appMay: [],
    },
    'platform_controls.audit_events': {
      reason:
        "The platform's own audit chain (ADR-011 §3, ADR-014 §8): events of no organisation, such as each start's config hash (SEC-OPS-05). Append-only for the app",
      columns: [
        'seq',
        'id',
        'recorded_at',
        'actor_type',
        'actor_id',
        'action',
        'details',
        'prev_hash',
        'hash',
        'mac',
        'mac_key_version',
      ],
    },
    'platform_controls.audit_head': {
      reason: "The platform audit chain's one head row, which the app locks and moves on with every event",
      columns: ['only_row', 'seq', 'hash', 'mac', 'mac_key_version'],
    },
    'platform_controls.handoff_pause': {
      reason:
        "The platform hand-off pause's one row (0057, SEC-OPS-03): one switch for every organisation's hand-offs to the bank, and the platform event that set it",
      columns: ['only_row', 'paused', 'event_seq', 'event_id'],
      // The lock's column alone (0079, PL-57): moving the pause is the operator's role's.
      appMayUpdate: ['only_row'],
    },
    'platform_controls.operator_signatures': {
      reason:
        "The operator's signature on each of its events on the platform chain (0079, PL-57), by its own key, which the API holds only the public half of. Of no organisation, as the chain is; the app reads it, and only the operator's role adds to it",
      columns: ['seq', 'id', 'signature', 'key_version'],
      // Read only: narrower than its append-only schema's rule, so an INSERT given to the app is drift.
      appMay: ['SELECT'],
    },
    'platform_controls.operator_signing': {
      reason:
        "Where the operator's signatures start on the platform chain (0079, PL-57): one row, written by the migration as it ran, read by the app and the operator, written by neither",
      columns: ['only_row', 'signed_from'],
      appMay: ['SELECT'],
    },
    'oauth.clients': {
      reason:
        "The MCP clients that registered themselves (0093, RFC 7591; 6E3a): a client registers before anyone is signed in or any organisation is known, and one client connects to many organisations. Its name is what it says it is, never trusted; it grants nothing: a connection is made only by a person's consent, inside their organisation. It keeps the network it registered from (an IPv4 /24, an IPv6 /48), for each network's own day's cap (0096, 6F1 G4), cleared once that day is past (0099, AG8). It keeps the MAC of what it registered, with a key the database never holds, and that key's version (0107, S207 H3): one planted or changed by anyone without the app's keys is never believed",
      columns: [
        'client_id',
        'name',
        'redirect_uris',
        'application_type',
        'grant_types',
        'software_id',
        'software_version',
        'created_at',
        'first_connected_at',
        'last_connected_at',
        'network',
        'mac',
        'mac_key_version',
      ],
      // Registered, read, and swept once unused; changed only to note when it connects (0094) and to clear its network a
      // day on (0099), never its addresses.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['first_connected_at', 'last_connected_at', 'network'],
    },
    'oauth.flows': {
      reason:
        "The OAuth authorization flows under way (0093, 6E3a): a client sends a person's browser here before anyone is signed in or any organisation chosen. A flow names the organisation and connection key it was allowed with by ID alone, and its code's SHA-256; a token is issued only once that organisation's own signed rows are read. Stated trade: it keeps the client's `state` until it ends, as OAuth sends it back unchanged, and the address that opened it (an IPv6 /64 as one) and its network (an IPv6 /48), for each source's and network's own cap (0096, 6F1 G4; 0099, AG8). A device's flow keeps the SHA-256 of the person who claimed it (0099). A flow keeps the MAC of what it was opened with and, once allowed, of its decision, with a key the database never holds, each with that key's version (0101, tamper pass S205): a row planted or changed by anyone without the app's keys is never shown, decided or exchanged",
      columns: [
        'id',
        'kind',
        'client_id',
        'redirect_uri',
        'state',
        'code_challenge',
        'scopes_asked',
        'resource',
        'browser_hash',
        'device_hash',
        'user_code_hash',
        'interval_s',
        'created_at',
        'ends_at',
        'decided_at',
        'outcome',
        'org_id',
        'key_id',
        'code_hash',
        'code_ends_at',
        'used_at',
        'polled_at',
        'source_key',
        'network_key',
        'person_hash',
        'failed_claims',
        'open_mac',
        'open_key_version',
        'decision_mac',
        'decision_key_version',
      ],
      // Opened, a device's claimed once by a browser and its person (0095, 0099), anyone else's claims counted (0099),
      // decided once and sealed (0101), its code used once, swept a day after it ends; never moved to another client.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: [
        'browser_hash',
        'person_hash',
        'failed_claims',
        'decided_at',
        'outcome',
        'org_id',
        'key_id',
        'code_hash',
        'code_ends_at',
        'used_at',
        'polled_at',
        'decision_mac',
        'decision_key_version',
      ],
    },
    'oauth.client_metadata': {
      reason:
        "The client ID metadata documents Agent X fetched for MCP clients on its allowlist (0095, 6E3c; CIMD): a client names itself by an https address before anyone is signed in, and one client connects to many organisations. A public document, fetched by a GET carrying no customer data (ADR-013), kept a day; it grants nothing: a connection is made only by a person's consent, inside their organisation. A document keeps the MAC of what it says and how long it is kept, with a key the database never holds, and that key's version (0107, S207 H3): one planted or changed by anyone without the app's keys is never believed",
      columns: [
        'client_id',
        'name',
        'redirect_uris',
        'grant_types',
        'fetched_at',
        'expires_at',
        'mac',
        'mac_key_version',
      ],
      // Kept, read, fetched again over its own row (sealed again with it, 0107) once its day is past, and swept.
      appMay: ['SELECT', 'INSERT', 'DELETE'],
      appMayUpdate: ['name', 'redirect_uris', 'grant_types', 'fetched_at', 'expires_at', 'mac', 'mac_key_version'],
    },
    'platform_controls.job_lease': {
      reason:
        "The lease on the API's jobs (0068, 4D2e D): one row saying which process leads, until when, and when the hand-off last beat. Of no organisation; a forged row delays jobs, which the dead-man rules see, and decides nothing",
      columns: ['name', 'holder', 'until', 'renewed_at', 'beating_at'],
    },
  },
  // The audit trails' schemas (ADR-004 §4): the app role may only add audit rows and read them (ADR-005 §9).
  appendOnlySchemas: ['audit', 'platform_controls', 'access'],
  appendOnlyExceptions: {
    'audit.heads':
      "Each organisation's chain head: the app locks it and moves it on with every event it records (ADR-006 §6, ADR-011 §3)",
    'platform_controls.audit_head':
      "The platform chain's head: the app locks it and moves it on with every event it records (ADR-006 §6, ADR-011 §3)",
    'platform_controls.handoff_pause':
      "The platform hand-off pause (0057, SEC-OPS-03): the app locks its one row first (ADR-006 §6 level 1), and since 0079 (PL-57) may update its only_row alone, which is what a lock needs; only the operator's role moves it",
    'platform_controls.job_lease':
      "The jobs' lease (0068): the app moves its one row as a process takes, renews and gives it up, never adding or deleting a row",
  },
  appReadsOnly: {
    'audit.operator_signatures':
      "The operator's signature on each of its events on an organisation's chain (0079, PL-57), by its own key, which the API holds only the public half of: only the operator's role adds to it",
    'audit.operator_signing_starts':
      "Where the operator's signatures start on each organisation's chain (0079, PL-57): written by the migration as it ran, read by the app and the operator, written by neither",
  },
  fillInTables: {
    'activity_exports.exports': {
      reason:
        "An admin's background download of the activity log (0053, decision 31): added once with its audit event, never changed. One changed would build another range, actor or format than the event records; one deleted would hide a download asked for",
      columns: [],
    },
    'activity_exports.files': {
      reason:
        'A month of a background download (0053): the app moves its state along `file_moves` and fills in its count, size and SHA-256 once ready. One deleted, or its export or month changed, would drop requests from the download unseen',
      columns: ['state', 'attempts', 'building_until', 'requests', 'bytes', 'sha256', 'ready_at', 'failure'],
    },
    'idempotency.keys': {
      reason:
        "Each write's idempotency key (ADR-007 §4): the app adds the key and fills in the write's result. A key deleted before its retention, or its namespace or hash changed, would let a retry do the write again",
      // TR-1 (migration 0115): the chain heads the write left, sealed with the key's names, filled in with its result.
      columns: [
        'result_status',
        'result_id',
        'head_seq',
        'head_hash',
        'platform_head_seq',
        'platform_head_hash',
        'head_mac',
        'head_mac_key_version',
      ],
      // The retention sweep (B1e, 0009); ADR-014 §3's default.
      sweptAfter: { column: 'created_at', days: IDEMPOTENCY_RETENTION_DAYS },
    },
    // The S68 audit: these three were held to no narrower rights than any tenant table's, so a wider
    // grant a later migration slipped in went unseen by CI-06 and the live guard alike.
    'identity.factor_reset_confirmations': {
      reason:
        "A contact's confirmation of a reset (0025): added once, never changed or deleted. One deleted would drop a confirmation a reset counts; one changed would put it down to another contact",
      columns: [],
    },
    'funding_sources.links': {
      reason:
        "A link Agent X started with the partner (0029): the app settles it once, from the partner's own answer. A link deleted would hide a start from the day's budget; its session, partner or starter changed would point it at another's",
      columns: ['outcome', 'source_id', 'settled_at'],
    },
    'funding_sources.consent_payees': {
      reason:
        'Whom each bank consent lets the business pay (0124, Phase 5 5B): added once as the partner first answers with the consent, never changed or deleted. Not sealed: the hand-off reads it to refuse early what the bank would refuse anyway; one planted widens nothing the bank allows, one deleted only drops the early check',
      columns: [],
    },
    'organizations.trade_licences': {
      reason:
        "The organisation's trade licence number (0125, Phase 5 5B3c): each version added once as an admin sets it, never changed or deleted, the newest standing. Not sealed: the bank checks the number against the business it knows; one planted can only make it refuse, one deleted sends an older number or none",
      columns: [],
    },
    'funding_sources.renewals': {
      reason:
        "A request Agent X started with the partner for a new bank consent naming the business's suppliers (0126, Phase 5 5B3b): settled once, from the partner's own answer. Not sealed: one planted or changed moves no source, as only the partner's answer does; deleting one would hide a renewal from its source's history and let a second open beside it",
      columns: ['outcome', 'consent_id', 'settled_at'],
    },
    'fake_partner.records': {
      reason:
        "The fake partner's own records on staging (0028): it moves a link's or a payee's state and keeps an alias; never a record deleted, nor its reference or organisation changed",
      columns: ['alias', 'body'],
    },
    'spend_requests.order_claims': {
      reason:
        "An order's claim (ADR-006 §11, 0039): the app adds it and only ever releases it, once its request or payment ends. A claim deleted, or its order, supplier or payee changed, would let the same order be paid twice",
      columns: ['released_at'],
    },
    'agents.connection_tokens': {
      reason:
        "An MCP connection's access and refresh tokens (0093, 6E3a): each a MAC of its secret over its kind, key, expiry and scopes. The app adds them and fills in a refresh token's use once; a second use revokes the connection. One deleted early refuses a working token; its use cleared, a refresh token could be used twice",
      columns: ['used_at'],
      // Past every token's life: an hour, 30 idle days, a connection's 90.
      sweptAfter: { column: 'created_at', days: 120 },
    },
    'limit_reservations.agent_periods': {
      reason:
        "An agent's month, only a lock target (ADR-006 §6–§7, partner decision 4; 0040): UPDATE on one column only because Postgres asks for it before a row lock, and `period_lock_only` refuses every change. A period deleted would let a request go on without the lock its monthly total serialises on",
      columns: ['created_at'],
    },
    'limit_reservations.reservations': {
      reason:
        'The capacity a request holds (ADR-006 §8, §10; 0040): the app adds it and moves its state along `reservation_moves`. A reservation deleted, or its amount, agent or month changed, would give capacity back unseen',
      columns: ['state', 'settled_at'],
    },
  },
  requiredForeignKeys: [
    {
      reason:
        "An organisation's row points at its directory entry (0008), so no organisation exists that the directory's list leaves out, and so none that the anchor check of every chain never reaches",
      table: 'organizations.organizations',
      columns: ['org_id'],
      references: 'directory.orgs',
      referencedColumns: ['org_id'],
    },
    {
      reason:
        "An MCP connection points at its own key with that key's agent (0093, 6E3a), so a connection can't be pointed at another agent's key, nor a token act as an agent its consent never named",
      table: 'agents.connections',
      columns: ['org_id', 'id', 'agent_id'],
      references: 'agents.agent_keys',
      referencedColumns: ['org_id', 'id', 'agent_id'],
    },
  ],
  partialUniqueIndexes: [
    {
      reason:
        "One supplier per payee key in an organisation, suspended suppliers included (0033, partner S71). Partial so payee_key is never a key column: Postgres counts only a full unique index's columns as keys, and a full one would turn the signed state's no-key write of the key into a key update (ADR-006 §6)",
      table: 'suppliers.suppliers',
      name: 'one_supplier_a_payee',
      columns: ['org_id', 'payee_key'],
      // As Postgres prints `WHERE payee_key IS NOT NULL` (ruleutils puts a NullTest in brackets), on 16 to 18.
      predicate: '(payee_key IS NOT NULL)',
    },
    {
      reason:
        "One open mandate an agent (PRD §3, the Pilot; 0035): waiting, ACTIVE or SUSPENDED, so a second can't be drafted while one is open. Partial so the status is never a key column, and a status change stays a no-key write (ADR-006 §6)",
      table: 'mandates.mandates',
      name: 'one_open_mandate_an_agent',
      columns: ['org_id', 'agent_id'],
      // As Postgres prints `WHERE status IN ('PENDING_ACCEPTANCE', 'ACTIVE', 'SUSPENDED')`.
      predicate: "(status = ANY (ARRAY['PENDING_ACCEPTANCE'::text, 'ACTIVE'::text, 'SUSPENDED'::text]))",
    },
    {
      reason:
        'One open claim an order by its supplier (ADR-006 §11, PRD §3.2; 0039): a second request for the same order waits on the first and is refused. Partial so a released claim (its request denied, cancelled or expired, its payment failed) no longer holds the order, and released_at is never a key column: a release stays a no-key write (ADR-006 §6)',
      table: 'spend_requests.order_claims',
      name: 'one_open_claim_a_supplier_order',
      columns: ['org_id', 'supplier_id', 'order_reference'],
      predicate: '(released_at IS NULL)',
    },
    {
      reason:
        "One open claim an order by its payee where the supplier has a payee key (ADR-014 §3; 0039): the same invoice to a supplier re-created with the same account. Partial as the supplier's claim is, and for claims with no payee key, which the supplier's alone holds",
      table: 'spend_requests.order_claims',
      name: 'one_open_claim_a_payee_order',
      columns: ['org_id', 'payee_key', 'order_reference'],
      predicate: '((released_at IS NULL) AND (payee_key IS NOT NULL))',
    },
    {
      reason:
        'One remittance email a payment (Phase 4 C2b, partner decision 34a; 0062): a second for the same transaction is refused. Partial as the outbox holds every other kind of notice too, many about the same thing',
      table: 'notifications.outbox',
      name: 'one_remittance_a_payment',
      columns: ['org_id', 'about_id'],
      predicate: "(kind = 'payment_remittance'::text)",
    },
    {
      reason:
        "One open proposal to mark a payment failed (Phase 4 gate H10; 0066): a second admin confirms the one open, never one of two. Partial as a payment's withdrawn and confirmed proposals stay for good",
      table: 'transactions.failure_proposals',
      name: 'one_open_proposal_a_payment',
      columns: ['org_id', 'transaction_id'],
      predicate: "(status = 'OPEN'::text)",
    },
    {
      reason:
        "One open proposal to mark a payment paid (LP11; 0130): a second admin confirms the one open, never one of two. Partial as a payment's withdrawn and confirmed proposals stay for good",
      table: 'transactions.paid_proposals',
      name: 'one_open_paid_proposal_a_payment',
      columns: ['org_id', 'transaction_id'],
      predicate: "(status = 'OPEN'::text)",
    },
    {
      reason:
        "One open renewal of a bank consent a source (0126, Phase 5 5B3b): a second would race the first at the bank. Partial so a source's settled renewals, any number of them, are kept beside it",
      table: 'funding_sources.renewals',
      name: 'one_open_renewal_a_source',
      columns: ['org_id', 'source_id'],
      predicate: '(outcome IS NULL)',
    },
  ],
  // 0079 (PL-57): what the operator's commands do, and no more; each is in the migration with its reason.
  operatorRights: [
    'CONNECT on this database',
    'DELETE on directory.holds_waiting',
    'INSERT on audit.events',
    'INSERT on audit.heads',
    'INSERT on audit.operator_signatures',
    'INSERT on directory.holds_waiting',
    'INSERT on directory.invites',
    'INSERT on directory.org_work',
    'INSERT on directory.orgs',
    'INSERT on identity.invitations',
    'INSERT on notifications.outbox',
    'INSERT on organizations.organizations',
    'INSERT on platform_controls.audit_events',
    'INSERT on platform_controls.audit_head',
    'INSERT on platform_controls.operator_signatures',
    // 0092 (CO8b): person-activity-export's read; a sealed day's digest reads every person's rows of that day.
    'SELECT on access.person_requests',
    'SELECT on access.requests',
    'SELECT on audit.events',
    'SELECT on audit.heads',
    'SELECT on audit.operator_signatures',
    'SELECT on audit.operator_signing_starts',
    // 0088 (OR2b): counting-contacts' read, every column but created_at.
    'SELECT on column identity.registered_contacts.added_by',
    'SELECT on column identity.registered_contacts.counts_from',
    'SELECT on column identity.registered_contacts.email_ciphertext',
    'SELECT on column identity.registered_contacts.email_key_version',
    'SELECT on column identity.registered_contacts.id',
    'SELECT on column identity.registered_contacts.org_id',
    'SELECT on column identity.registered_contacts.state_event_id',
    'SELECT on column identity.registered_contacts.state_version',
    'SELECT on column identity.registered_contacts.status',
    'SELECT on column identity.registered_contacts.step_up_challenge_id',
    'SELECT on directory.holds_waiting',
    'SELECT on directory.members',
    'SELECT on directory.org_work',
    'SELECT on directory.orgs',
    'SELECT on identity.invitations',
    'SELECT on identity.user_contacts',
    'SELECT on identity.users',
    'SELECT on organizations.organizations',
    'SELECT on platform_controls.audit_events',
    'SELECT on platform_controls.audit_head',
    'SELECT on platform_controls.handoff_pause',
    'SELECT on platform_controls.operator_signatures',
    'SELECT on platform_controls.operator_signing',
    'UPDATE on column audit.heads.hash',
    'UPDATE on column audit.heads.mac',
    'UPDATE on column audit.heads.mac_key_version',
    'UPDATE on column audit.heads.seq',
    'UPDATE on column directory.org_work.due_at',
    'UPDATE on column directory.org_work.marks',
    'UPDATE on column identity.invitations.accepted_by',
    'UPDATE on column identity.invitations.expires_at',
    'UPDATE on column identity.invitations.invited_by',
    'UPDATE on column identity.invitations.role',
    'UPDATE on column identity.invitations.state_event_id',
    'UPDATE on column identity.invitations.state_version',
    'UPDATE on column identity.invitations.status',
    'UPDATE on column identity.invitations.step_up_challenge_id',
    'UPDATE on column organizations.organizations.state_event_id',
    'UPDATE on column organizations.organizations.state_version',
    'UPDATE on column organizations.organizations.status',
    'UPDATE on column platform_controls.audit_head.hash',
    'UPDATE on column platform_controls.audit_head.mac',
    'UPDATE on column platform_controls.audit_head.mac_key_version',
    'UPDATE on column platform_controls.audit_head.seq',
    'UPDATE on column platform_controls.handoff_pause.event_id',
    'UPDATE on column platform_controls.handoff_pause.event_seq',
    'UPDATE on column platform_controls.handoff_pause.paused',
    'USAGE on schema access',
    'USAGE on schema audit',
    'USAGE on schema directory',
    'USAGE on schema identity',
    'USAGE on schema notifications',
    'USAGE on schema organizations',
    'USAGE on schema platform_controls',
  ],
};
