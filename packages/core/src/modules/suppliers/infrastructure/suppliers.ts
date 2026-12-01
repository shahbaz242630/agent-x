// Suppliers and their versions (0032). Both are authority tables (ADR-012
// §2), so a supplier's status, its current, pending and verified versions,
// its cooling-off, its verifier and its payee key, and everything a version
// says (its supplier and number, its name, which contacts it holds and since
// when its phone is the one it has, the independent source, who entered it
// and when, and its payee reference) must equal the row's latest signed
// event, and every read goes through the audit module's verifiedState with
// the descriptions below. Both are on the product's authority-table list
// (packages/core/src/authority-tables.ts), at the supplier's level in the
// lock order (ADR-006 §6: 6), the supplier before its versions.
//
// A supplier is added in one transaction, withSignedStates' for its
// organisation, with its first version: both rows, then the supplier's first
// signed state, then the version's. A later version is added the same way,
// its supplier read for change first. The inserts are the only queries on
// these tables outside the audit module's steps but for reading a version's
// encrypted contacts and the rows' IDs and creation times, as for an agent's
// row (agents.ts says why a plain insert is safe). The seals are MACs, so no
// name or contact is ever put in an event. A version is made once: 0032's
// `made_once` refuses any change to one after its first signed state.
//
// A supplier is VERIFIED only on the version verified, with no change
// waiting (0032's `verified_rests_on_its_version`; the domain's
// stillVerified): verifying records the verifier and that version first,
// unverifying clears them after, and one suspended comes back verified only
// while it is still verified.
//
// A later version's payee reference comes from a registration of its
// supplier, registered for it (registrations.ts, E2), or is carried from the
// version it follows. A payee change waits as the pending version, inert,
// the supplier keeping the payee key of the version it pays; only the
// admin's step-up confirmation makes it current, with its payee key, one
// supplier's alone in the organisation (0033's `one_supplier_a_payee`).
//
// A version's contacts are encrypted under one key version with the
// organisation, the version and the contact's kind as associated data
// (ADR-011 §2), and opened only from a version the caller read through its
// signed state.
import { holdTransactionLock, type SignedStateTable } from '@agentx/platform/db';
import { KeyError, type KeyProvider } from '@agentx/platform/keys';
import { sql, type Transaction } from 'kysely';

import {
  type AuditActor,
  type AuditDetails,
  type AuditTables,
  checkOf,
  type PageAsked,
  type PageShown,
  type RecordedState,
  type SignedStates,
  type StateCheck,
  type TamperSign,
  verifiedPage,
  type VerifiedState,
} from '../../audit/index.ts';
import {
  contactsHeld,
  reactivationOf,
  type SourceKind,
  SOURCE_KINDS,
  SUPPLIER,
  type SupplierContacts,
  type SupplierDetails,
  supplierDetails,
  type SupplierStatus,
} from '../domain/supplier.ts';
import { oneOf, timeOf, wholeOf } from '../../../shared-kernel/index.ts';
import type { RegistrationRecord } from './registrations.ts';
import { REMITTANCE_EMAIL_UNSET, type RemittanceEmail, setRemittance } from './remittance.ts';
import type { SuppliersTables } from './tables.ts';

/** A supplier's row, as the signed state reads, records and moves it. */
export const SUPPLIERS = {
  table: 'suppliers.suppliers',
  subject: 'supplier',
  fields: [
    { column: 'status', type: 'text' },
    { column: 'current_version_id', type: 'uuid' },
    { column: 'pending_version_id', type: 'uuid' },
    { column: 'cooling_off_until', type: 'timestamptz' },
    { column: 'verified_by', type: 'uuid' },
    { column: 'verified_version_id', type: 'uuid' },
    { column: 'payee_key', type: 'text' },
    { column: 'payee_key_version', type: 'integer' },
  ],
  rules: SUPPLIER,
  // The actions a request's authority reads from its history (state-trail.ts, TR-3 residual 75): CANCEL_BRAKES,
  // PAUSE_EVENTS and the rest in apps/api, held to these by its tracked-actions test.
  tracks: [
    'supplier.suspend',
    'supplier.unverify',
    'supplier.pending_requests_chosen',
    'supplier.reactivate',
    'supplier.reactivate_verified',
    'supplier.details_changed',
    'supplier.payee_change_confirmed',
  ],
  // VERIFIED only on the version verified, with nothing pending (0032): CI's A3c allows this one check over the status with other columns.
  statusConditions: {
    verified_rests_on_its_version:
      "CHECK (((status <> 'VERIFIED'::text) OR ((verified_version_id IS NOT NULL) AND (verified_version_id = current_version_id) AND (pending_version_id IS NULL))))",
  },
} as const satisfies SignedStateTable & {
  readonly rules: typeof SUPPLIER;
  readonly statusConditions: Readonly<Record<string, string>>;
};

/** A supplier version's row, as the signed state reads and records it: made once, never moved (0032's `made_once`). */
export const SUPPLIER_VERSIONS = {
  table: 'suppliers.supplier_versions',
  subject: 'supplier_version',
  fields: [
    { column: 'supplier_id', type: 'uuid' },
    { column: 'version', type: 'integer' },
    { column: 'display_name', type: 'text' },
    { column: 'contacts', type: 'text' },
    { column: 'phone_since', type: 'timestamptz' },
    { column: 'source_kind', type: 'text' },
    { column: 'source_ref', type: 'text' },
    { column: 'entered_by', type: 'uuid' },
    { column: 'entered_at', type: 'timestamptz' },
    { column: 'registration_id', type: 'uuid' },
    { column: 'beneficiary_ref', type: 'text' },
    { column: 'payee_hint', type: 'text' },
  ],
  madeOnce: true,
} as const satisfies SignedStateTable & { readonly madeOnce: true };

/** A transaction on the tables suppliers are added and read in, opened by withSignedStates for their organisation. */
export type SuppliersTransaction = Transaction<SuppliersTables & AuditTables>;

interface SupplierKey {
  readonly orgId: string;
  readonly id: string;
}

/** The kinds of contact a version keeps encrypted, each in a column of its own (`<kind>_ciphertext`). */
type ContactKind = 'phone' | 'email' | 'licence';

/**
 * A contact's associated data: the organisation, the version (whose ID names
 * one version of one supplier) and the kind, so it opens nowhere else.
 */
const contactAssociatedData = (key: { readonly orgId: string; readonly versionId: string }, kind: ContactKind) =>
  [`suppliers.supplier_versions.${kind}`, key.orgId.toLowerCase(), key.versionId.toLowerCase()] as const;

/**
 * Each contact given, encrypted for its own version and kind, all under one
 * key version, which the row keeps once: a rotation landing between two of
 * them would leave one that never opens, so that is refused.
 */
function sealContacts(
  keys: KeyProvider,
  key: { readonly orgId: string; readonly versionId: string },
  contacts: SupplierContacts,
) {
  const seal = (kind: ContactKind, value: string) =>
    keys.encrypt('field-encryption', Buffer.from(value, 'utf8'), contactAssociatedData(key, kind));
  const phone = seal('phone', contacts.phone);
  const email = contacts.email === null ? null : seal('email', contacts.email);
  const licence = contacts.tradeLicence === null ? null : seal('licence', contacts.tradeLicence);
  if ([email, licence].some((sealed) => sealed !== null && sealed.keyVersion !== phone.keyVersion)) {
    throw new Error("A version's contacts were sealed under two key versions");
  }
  return {
    phone_ciphertext: phone.ciphertext,
    email_ciphertext: email?.ciphertext ?? null,
    licence_ciphertext: licence?.ciphertext ?? null,
    contacts_key_version: phone.keyVersion,
  };
}

/** A version of a supplier's details, as a use case makes it. */
export interface NewVersion {
  readonly orgId: string;
  /** Its ID, made by the server. */
  readonly id: string;
  readonly supplierId: string;
  /** Its number: the supplier's next. A number the supplier has already is refused by the table's key. */
  readonly version: number;
  /** Its name, contacts and independent source, as supplierDetails keeps them (checked again here). */
  readonly supplier: SupplierDetails;
  /** The membership of the member who entered them, checked active by the use case. */
  readonly enteredBy: string;
  readonly enteredAt: Date;
  /** Who is making it. */
  readonly actor: AuditActor;
  /** More facts for its event, such as the step-up it was confirmed with. */
  readonly details?: AuditDetails;
}

/** A version's payee reference (E2): the registration that gave it, the reference and the partner's hint, or none. */
type PayeeReference = Pick<VersionRecord, 'registrationId' | 'beneficiaryRef' | 'payeeHint'>;

const NO_PAYEE: PayeeReference = { registrationId: null, beneficiaryRef: null, payeeHint: null };

/** The version's row, checked: its sealed fields, its encrypted contacts, and the facts its event names. */
function versionRow(
  keys: KeyProvider,
  { orgId, id, supplierId, version, supplier, enteredBy, enteredAt }: NewVersion,
  phoneSince: Date,
  payee: PayeeReference,
) {
  const kept = supplierDetails(supplier);
  const fields = {
    supplier_id: supplierId,
    version,
    display_name: kept.displayName,
    contacts: contactsHeld(kept.contacts),
    phone_since: phoneSince,
    source_kind: kept.source.kind,
    source_ref: kept.source.ref,
    entered_by: enteredBy,
    entered_at: enteredAt,
    registration_id: payee.registrationId,
    beneficiary_ref: payee.beneficiaryRef,
    payee_hint: payee.payeeHint,
  };
  return {
    fields,
    sealed: sealContacts(keys, { orgId, versionId: id }, kept.contacts),
    facts: { supplierId, version, contacts: fields.contacts, sourceKind: kept.source.kind },
  };
}

type VersionRow = ReturnType<typeof versionRow>;

/** Adds the version's row, as versionRow made it. Signed by `recordVersion`, in the same transaction. */
async function insertVersion(tx: SuppliersTransaction, orgId: string, id: string, row: VersionRow): Promise<void> {
  await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') in the same transaction (see the top of this file)
    .insertInto(SUPPLIER_VERSIONS.table)
    .values({ org_id: orgId, id, ...row.fields, ...row.sealed })
    .execute();
}

const recordVersion = (
  tx: SuppliersTransaction,
  states: SignedStates,
  { orgId, id, actor, details = {} }: NewVersion,
  row: VersionRow,
): Promise<RecordedState> =>
  states.record(tx, SUPPLIER_VERSIONS, { orgId, id }, 'new', row.fields, {
    actor,
    action: 'supplier_version.made',
    details: { ...details, ...row.facts },
  });

/**
 * The payee reference of a later version: the registration's, which must be
 * REGISTERED, of the version's supplier and for this very version (each
 * registration names the version it was started for, 0033's
 * `one_registration_a_version`); or, with none, the version it follows'.
 */
function payeeOf({
  id,
  supplierId,
  follows,
  registration,
}: Pick<NewVersion, 'id' | 'supplierId'> & {
  readonly follows: VersionRecord;
  readonly registration?: RegistrationRecord;
}): PayeeReference {
  if (registration === undefined) {
    const { registrationId, beneficiaryRef, payeeHint } = follows;
    return { registrationId, beneficiaryRef, payeeHint };
  }
  if (
    registration.status !== 'REGISTERED' ||
    registration.supplierId !== supplierId.toLowerCase() ||
    registration.versionId !== id.toLowerCase()
  ) {
    throw new RangeError("A version's payee comes from a registration of its supplier, registered for it");
  }
  return {
    registrationId: registration.id,
    beneficiaryRef: registration.beneficiaryRef,
    payeeHint: registration.payeeHint,
  };
}

/**
 * Makes a later version of a supplier's details (E2, E3), in the caller's
 * transaction, which must be withSignedStates' for its organisation and read
 * the supplier with `change` first (`of`; the lock order: the supplier, then
 * its versions). `follows` is the version it follows, as the caller read it:
 * the supplier's current version, and nothing else (RangeError otherwise, as
 * for another supplier's), so `phone_since` is carried over only from the
 * phone payments use now, while it stays the same; from a new phone it is
 * the new version's own time, so the call-back's "unchanged for 30 days"
 * (E3) reads one field. Its payee reference is `registration`'s (Tx 2,
 * ADR-014 §3: REGISTERED, of this supplier, for this version, or a
 * RangeError), or else carried forward from the version it follows, so a
 * change of details keeps the payee payments use. Putting it in waiting is
 * stagePayeeChange's, and making it current, with its payee key,
 * confirmPayeeChange's. Details it can't have are `SupplierDetailsRefused`; each
 * is refused before any SQL runs.
 */
export async function addVersion(
  tx: SuppliersTransaction,
  states: SignedStates,
  keys: KeyProvider,
  version: NewVersion & {
    readonly of: { readonly supplier: SupplierRecord };
    readonly follows: VersionRecord;
    readonly registration?: RegistrationRecord;
  },
): Promise<RecordedState> {
  const { supplier } = version.of;
  // Its supplier's current version is that supplier's own (0032's key), so following it is following the same supplier.
  if (supplier.id !== version.supplierId.toLowerCase() || version.follows.id !== supplier.currentVersionId) {
    throw new RangeError("A later version follows its own supplier's current version");
  }
  const payee = payeeOf(version);
  // Checked before any SQL runs, as the row is made below.
  const { phone } = supplierDetails(version.supplier).contacts;
  const before = await contactsOf(tx, keys, version.orgId, version.follows);
  const phoneSince = before.phone === phone ? version.follows.phoneSince : version.enteredAt;
  const row = versionRow(keys, version, phoneSince, payee);
  await insertVersion(tx, version.orgId, version.id, row);
  return recordVersion(tx, states, version, row);
}

export interface NewSupplier {
  readonly orgId: string;
  /** Its ID, made by the server. */
  readonly id: string;
  /** Its first version's ID, made by the server. */
  readonly versionId: string;
  /** Its name, contacts and independent source, as supplierDetails keeps them (checked again here). */
  readonly supplier: SupplierDetails;
  /** The membership of the member who entered them, checked active by the use case. */
  readonly enteredBy: string;
  /** Whether it is emailed when it is paid (0061, partner decision 34b), as the admin chose. */
  readonly remittanceEmail: RemittanceEmail;
  readonly createdAt: Date;
  /** Who is adding it. */
  readonly actor: AuditActor;
  /** More facts for its events, such as the step-up it was confirmed with. */
  readonly details?: AuditDetails;
}

/**
 * Adds the supplier, UNVERIFIED, with its first version and its remittance
 * setting (0061), in the caller's transaction, which must be
 * withSignedStates' for its organisation. Details it can't have are
 * `SupplierDetailsRefused`, before any SQL runs. Gives the supplier's first
 * signed state, then the version's.
 */
export async function addSupplier(
  tx: SuppliersTransaction,
  states: SignedStates,
  keys: KeyProvider,
  { remittanceEmail, ...added }: NewSupplier,
): Promise<{ readonly supplier: RecordedState; readonly version: RecordedState }> {
  const recorded = await addSupplierUnset(tx, states, keys, added);
  const { orgId, id, createdAt, actor, details = {} } = added;
  // Its setting after its version, as the lock order has them.
  await setRemittance(
    tx,
    states,
    { outcome: 'unset', remittanceEmail: REMITTANCE_EMAIL_UNSET },
    { orgId, supplierId: id, remittanceEmail, at: createdAt, actor, details },
  );
  return recorded;
}

/**
 * The supplier and its first version with no remittance setting: a supplier
 * as added before 0061, which reads as `on` (remittance.ts). addSupplier's
 * first steps; alone, only tests make one, to model those (the API's
 * supplier-remittance.db.test.ts too); never a route.
 */
export async function addSupplierUnset(
  tx: SuppliersTransaction,
  states: SignedStates,
  keys: KeyProvider,
  { orgId, id, versionId, supplier, enteredBy, createdAt, actor, details = {} }: Omit<NewSupplier, 'remittanceEmail'>,
): Promise<{ readonly supplier: RecordedState; readonly version: RecordedState }> {
  const first: NewVersion = {
    orgId,
    id: versionId,
    supplierId: id,
    version: 1,
    supplier,
    enteredBy,
    enteredAt: createdAt,
    actor,
    details,
  };
  // Its first phone is the supplier's from when it was entered; its payee comes with a later version (E2).
  const row = versionRow(keys, first, createdAt, NO_PAYEE);
  const supplierFields = {
    status: SUPPLIER.initial,
    current_version_id: versionId,
    pending_version_id: null,
    cooling_off_until: null,
    verified_by: null,
    verified_version_id: null,
    payee_key: null,
    payee_key_version: null,
  };
  await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a new row, a plain insert, signed by record('new') just below (see the top of this file)
    .insertInto(SUPPLIERS.table)
    .values({ org_id: orgId, id, ...supplierFields, created_at: createdAt })
    .execute();
  await insertVersion(tx, orgId, versionId, row);
  // The supplier before its version, as the lock order has them.
  const recorded = await states.record(tx, SUPPLIERS, { orgId, id }, 'new', supplierFields, {
    actor,
    action: 'supplier.added',
    details: { ...details, versionId },
  });
  return { supplier: recorded, version: await recordVersion(tx, states, first, row) };
}

/** A supplier, as its signed state says. */
export interface SupplierRecord {
  readonly id: string;
  readonly status: SupplierStatus;
  /** The version payments use. */
  readonly currentVersionId: string;
  /** A change waiting for its step-up and verification, or null. */
  readonly pendingVersionId: string | null;
  readonly coolingOffUntil: Date | null;
  /** The verifier's membership, and the version they verified, or null. */
  readonly verifiedBy: string | null;
  readonly verifiedVersionId: string | null;
  /** The payee key (ADR-014 §3) and its key's version, or null; the version is null for a partner's own identity. */
  readonly payeeKey: string | null;
  readonly payeeKeyVersion: number | null;
}

/** A supplier read by its ID and verified, with the state a change records from; missing; or tampered with. */
export type SupplierCheck =
  | { readonly outcome: 'found'; readonly supplier: SupplierRecord; readonly state: VerifiedState }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

/** The supplier's record from its verified fields, or undefined when one isn't of its kind. */
function supplierRecordOf(id: string, fields: ReadonlyMap<string, string | null>): SupplierRecord | undefined {
  const status = oneOf(SUPPLIER.states, fields.get('status'));
  const currentVersionId = fields.get('current_version_id');
  const pendingVersionId = fields.get('pending_version_id');
  const coolingOffUntil = timeOf(fields.get('cooling_off_until'));
  const verifiedBy = fields.get('verified_by');
  const verifiedVersionId = fields.get('verified_version_id');
  const payeeKey = fields.get('payee_key');
  const payeeKeyVersion = wholeOf(fields.get('payee_key_version'));
  if (
    status === undefined ||
    typeof currentVersionId !== 'string' ||
    pendingVersionId === undefined ||
    coolingOffUntil === undefined ||
    verifiedBy === undefined ||
    verifiedVersionId === undefined ||
    payeeKey === undefined ||
    payeeKeyVersion === undefined
  ) {
    return undefined;
  }
  return {
    id,
    status,
    currentVersionId,
    pendingVersionId,
    coolingOffUntil,
    verifiedBy,
    verifiedVersionId,
    payeeKey,
    payeeKeyVersion,
  };
}

/**
 * The supplier, by its ID, read and verified in the caller's transaction,
 * which must be withSignedStates' for its organisation: `share` for a
 * decision, `change` for a change (its state then what `record` takes).
 * Tampered with, the alarm is raised and the organisation held; anything but
 * `found` grants nothing.
 */
export async function supplierOf(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  lock: 'share' | 'change',
): Promise<SupplierCheck> {
  const state = await states.verifiedState(tx, SUPPLIERS, key, lock);
  if (state.outcome !== 'verified') return state;
  return { outcome: 'found', supplier: supplierFrom(key.id, state), state };
}

/** The supplier its verified state holds. */
function supplierFrom(id: string, state: VerifiedState): SupplierRecord {
  const supplier = supplierRecordOf(id.toLowerCase(), state.fields);
  // The table's checks hold each field to its kind, and the seal to what was written.
  if (supplier === undefined) throw new Error(`A verified supplier holds a field that isn't one of its own: ${id}`);
  return supplier;
}

/** Who moves a supplier, and the facts their events name. */
interface SupplierChange {
  readonly actor: AuditActor;
  readonly details?: AuditDetails;
}

/** The supplier read again for change, in this transaction, after a step moved it: it is there, or something past the app is at work. */
async function againForChange(tx: SuppliersTransaction, states: SignedStates, key: SupplierKey) {
  const read = await supplierOf(tx, states, key, 'change');
  if (read.outcome !== 'found') throw new Error(`A supplier moved in this transaction is gone: ${key.id}`);
  return read;
}

/** Moves the supplier by `event`, which its machine must allow from where it stands; the caller decided it may. */
async function move(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  event: 'verify' | 'unverify' | 'suspend' | 'reactivate' | 'reactivate_verified',
  { actor, details = {} }: SupplierChange,
): Promise<void> {
  const moved = await states.changeStatus(tx, SUPPLIERS, key, event, {
    actor,
    action: `supplier.${event}`,
    details,
  });
  if (moved.outcome !== 'changed') throw new RangeError(`A supplier can't ${event} from where it stands: ${key.id}`);
}

/**
 * Verifies the supplier (E3), in the caller's transaction, which read it with
 * `change` (`found`): first the verifier and the version they verified (its
 * current one), then UNVERIFIED > VERIFIED. One with a change waiting, or
 * not UNVERIFIED, is refused (RangeError) before any SQL runs. Gives the
 * supplier as it now stands.
 */
/** The supplier's record of a verification: it names the version verified, which verifying reads back (E3-2a). */
export const VERIFIER_RECORDED = 'supplier.verifier_recorded';

export async function verifySupplier(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord; readonly state: VerifiedState },
  { verifiedBy, ...change }: SupplierChange & { readonly verifiedBy: string },
): Promise<SupplierRecord> {
  const { supplier } = found;
  if (supplier.status !== 'UNVERIFIED' || supplier.pendingVersionId !== null) {
    throw new RangeError('Only an unverified supplier with no change waiting is verified');
  }
  const verified = { verified_by: verifiedBy, verified_version_id: supplier.currentVersionId };
  await states.record(tx, SUPPLIERS, key, found.state, verified, {
    actor: change.actor,
    action: VERIFIER_RECORDED,
    details: { ...change.details, verifiedVersionId: supplier.currentVersionId },
  });
  await move(tx, states, key, 'verify', change);
  return (await againForChange(tx, states, key)).supplier;
}

/**
 * Takes the supplier back to UNVERIFIED (a change of its details, E3), in the
 * caller's transaction, which read it with `change` (`found`): the move, then
 * the verifier and the version they verified cleared, so nothing verified is
 * left to come back to. Gives the supplier as it now stands.
 */
export async function unverifySupplier(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord },
  change: SupplierChange,
): Promise<SupplierRecord> {
  if (found.supplier.status !== 'VERIFIED') throw new RangeError('Only a verified supplier is unverified');
  await move(tx, states, key, 'unverify', change);
  return clearVerification(tx, states, key, change);
}

/** The verifier and the version they verified cleared, recorded; the supplier as it now stands. */
async function clearVerification(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  { actor, details = {} }: SupplierChange,
): Promise<SupplierRecord> {
  const read = await againForChange(tx, states, key);
  if (read.supplier.verifiedVersionId === null && read.supplier.verifiedBy === null) return read.supplier;
  await states.record(
    tx,
    SUPPLIERS,
    key,
    read.state,
    { verified_by: null, verified_version_id: null },
    { actor, action: 'supplier.verification_cleared', details },
  );
  return { ...read.supplier, verifiedBy: null, verifiedVersionId: null };
}

/**
 * Puts the business's brake on the supplier (E1-2), in the caller's
 * transaction, which read it with `change` (`found`): UNVERIFIED or VERIFIED
 * > SUSPENDED, its verification kept for reactivateSupplier to weigh. One
 * SUSPENDED already is refused by its machine (RangeError): the use case
 * answers a brake pressed twice as it is. Gives nothing: the use case answers
 * from the supplier read again, so a second read here would be thrown away
 * (#221's review: few calls a request).
 */
export async function suspendSupplier(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord },
  change: SupplierChange,
): Promise<void> {
  await move(tx, states, key, 'suspend', change);
}

/**
 * Lets a suspended supplier off its brake, in the caller's transaction,
 * which read it with `change` (`found`): back VERIFIED only while it is still
 * verified (stillVerified), otherwise UNVERIFIED with anything once verified
 * cleared. One not SUSPENDED is refused (RangeError) before any SQL runs.
 * Gives nothing, as suspendSupplier: the use case answers from the supplier
 * read again, so a read here would be thrown away (few calls a request).
 */
export async function reactivateSupplier(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord },
  change: SupplierChange,
): Promise<void> {
  if (found.supplier.status !== 'SUSPENDED') throw new RangeError('Only a suspended supplier is reactivated');
  const event = reactivationOf(found.supplier);
  await move(tx, states, key, event, change);
  if (event === 'reactivate') await clearVerification(tx, states, key, change);
}

/**
 * A payee change: the version made with a registration's reference, that
 * registration, and the supplier's current version as the caller read it.
 */
interface PayeeChange {
  readonly version: VersionRecord;
  readonly registration: RegistrationRecord;
  readonly current: VersionRecord;
}

/**
 * Refuses, before any SQL runs, a payee change for a VERIFIED supplier (the
 * caller unverifies it first), or one whose version wasn't made from the
 * registration: REGISTERED, of this supplier, started for that very version,
 * which names it (a version carrying the payee forward names its follows'),
 * and newer than the supplier's current version, so a change overtaken is
 * never staged or confirmed again. A withdrawn one is newer still; the API
 * never stages it again, as Tx 2 stages only the version it has just made.
 */
function mayChangePayee(supplier: SupplierRecord, { version, registration, current }: PayeeChange): void {
  if (supplier.status === 'VERIFIED') {
    throw new RangeError('A verified supplier is unverified before its payee changes');
  }
  if (
    registration.status !== 'REGISTERED' ||
    registration.supplierId !== supplier.id ||
    version.supplierId !== supplier.id ||
    version.id !== registration.versionId ||
    version.registrationId !== registration.id
  ) {
    throw new RangeError("A supplier's payee comes from a version made from its own registration, registered");
  }
  if (current.id !== supplier.currentVersionId || version.version <= current.version) {
    throw new RangeError("A supplier's payee changes only to a version newer than the one it pays now");
  }
}

/**
 * Puts a payee change in waiting (E2, Tx 2), in the caller's transaction,
 * which read the supplier with `change` (`found`) and made the version
 * `registration` was started for (addVersion with it): that version pending,
 * and nothing else. The supplier keeps the payee key of the version it pays,
 * so the change stays inert until the admin's step-up confirms it
 * (confirmPayeeChange, ADR-014 §3). One with a change waiting already, or
 * one mayChangePayee refuses, is refused (RangeError) before any SQL runs.
 * Gives the supplier as it now stands.
 */
export async function stagePayeeChange(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord; readonly state: VerifiedState },
  change: PayeeChange,
  { actor, details = {} }: SupplierChange,
): Promise<SupplierRecord> {
  if (found.supplier.pendingVersionId !== null) throw new RangeError('A supplier has one change waiting at a time');
  mayChangePayee(found.supplier, change);
  const { version, registration } = change;
  await states.record(
    tx,
    SUPPLIERS,
    key,
    found.state,
    { pending_version_id: version.id },
    {
      actor,
      action: 'supplier.payee_change_staged',
      details: { ...details, registrationId: registration.id, pendingVersionId: version.id },
    },
  );
  return { ...found.supplier, pendingVersionId: version.id };
}

/**
 * Confirms a payee change waiting (E2, after the admin's step-up, ADR-014
 * §3), in the caller's transaction, which read the supplier with `change`
 * (`found`): the pending version made current, and the registration's payee
 * key (its key's version with it) the supplier's, in one signed state, so
 * the key always moves with the version it pays. 0033's
 * `one_supplier_a_payee` refuses a key another supplier of the organisation
 * holds, a suspended one included (isPayeeTaken). Its cooling-off starts
 * here, ending `coolingOffUntil` (ADR-014 §3 step 4); a time that isn't one
 * is refused (RangeError) as it is sealed, before the row is written. A
 * change that isn't the one waiting, or one mayChangePayee refuses, is
 * refused (RangeError) before any SQL runs. A suspended supplier's
 * verification, if any, stays on the version it was, so it comes back
 * UNVERIFIED (stillVerified). Gives the supplier as it now stands.
 */
export async function confirmPayeeChange(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord; readonly state: VerifiedState },
  change: PayeeChange,
  { actor, details = {}, coolingOffUntil }: SupplierChange & { readonly coolingOffUntil: Date },
): Promise<SupplierRecord> {
  const { version, registration } = change;
  if (found.supplier.pendingVersionId !== version.id) throw new RangeError('Only the change waiting is confirmed');
  mayChangePayee(found.supplier, change);
  const confirmed = {
    current_version_id: version.id,
    pending_version_id: null,
    cooling_off_until: coolingOffUntil,
    payee_key: registration.payeeKey,
    payee_key_version: registration.payeeKeyVersion,
  };
  await states.record(tx, SUPPLIERS, key, found.state, confirmed, {
    actor,
    action: 'supplier.payee_change_confirmed',
    details: { ...details, registrationId: registration.id, currentVersionId: version.id },
  });
  return {
    ...found.supplier,
    currentVersionId: version.id,
    pendingVersionId: null,
    coolingOffUntil,
    payeeKey: registration.payeeKey,
    payeeKeyVersion: registration.payeeKeyVersion,
  };
}

/**
 * Withdraws the change waiting (E2: the admin's step-up refused or abandoned,
 * or its key taken by another supplier first), in the caller's transaction,
 * which read the supplier with `change` (`found`): no version pending, so
 * another change may be staged and the supplier verified again. Its payee is
 * untouched. `pendingVersionId` must be the change waiting (RangeError
 * otherwise, before any SQL runs), so a withdrawal meant for one change never
 * clears another. Gives the supplier as it now stands.
 */
export async function withdrawPayeeChange(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord; readonly state: VerifiedState },
  pendingVersionId: string,
  { actor, details = {} }: SupplierChange,
): Promise<SupplierRecord> {
  if (found.supplier.pendingVersionId !== pendingVersionId.toLowerCase()) {
    throw new RangeError('Only the change waiting is withdrawn');
  }
  await states.record(
    tx,
    SUPPLIERS,
    key,
    found.state,
    { pending_version_id: null },
    { actor, action: 'supplier.payee_change_withdrawn', details: { ...details, pendingVersionId } },
  );
  return { ...found.supplier, pendingVersionId: null };
}

/**
 * Changes a supplier's details (ADR-012 §1: "contact changes are sensitive
 * too"; E3-2b), in the caller's transaction, which read it with `change`
 * (`found`), with no change waiting (RangeError otherwise): a VERIFIED one
 * first goes back to UNVERIFIED, its verification cleared (0032 holds a
 * VERIFIED supplier to the version verified); then `version`, following the
 * current one and keeping its payee (addVersion), is made current at once.
 * A new phone starts its own `phone_since`, so a call-back to it waits 30
 * days. A suspended supplier stays suspended, and comes back UNVERIFIED
 * (reactivationOf: its verified version is no longer current). The change's
 * event names the version made current and the one it follows, so the
 * requests a pause carries are found by walking back (E3). Gives the
 * supplier as it now stands.
 */
export async function changeDetails(
  tx: SuppliersTransaction,
  states: SignedStates,
  keys: KeyProvider,
  key: SupplierKey,
  found: { readonly supplier: SupplierRecord; readonly state: VerifiedState },
  version: NewVersion & { readonly follows: VersionRecord },
): Promise<SupplierRecord> {
  if (found.supplier.pendingVersionId !== null) throw new RangeError('Details change only with no change waiting');
  const change = { actor: version.actor, details: version.details ?? {} };
  let from = found;
  if (found.supplier.status === 'VERIFIED') {
    await unverifySupplier(tx, states, key, found, change);
    from = await againForChange(tx, states, key);
  }
  await addVersion(tx, states, keys, { ...version, of: from });
  await states.record(
    tx,
    SUPPLIERS,
    key,
    from.state,
    { current_version_id: version.id },
    {
      ...change,
      action: 'supplier.details_changed',
      details: { ...change.details, versionId: version.id, followsVersionId: version.follows.id },
    },
  );
  return (await againForChange(tx, states, key)).supplier;
}

/**
 * How many changes of its suppliers the organisation entered after `since`:
 * every version past a supplier's first (a payee registered, details
 * changed), never a supplier added, which has its own budget. The day's
 * budget's count (E3-2b), in one statement.
 */
export async function changesEnteredSince(tx: SuppliersTransaction, orgId: string, since: Date): Promise<number> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a count alone, for a budget; no version is decided on from it
    .selectFrom(SUPPLIER_VERSIONS.table)
    .select(sql<number>`pg_catalog.count(*)::int`.as('entered'))
    .where('org_id', '=', orgId)
    .where('version', '>', 1)
    .where('entered_at', '>', since)
    .executeTakeFirstOrThrow();
  return row.entered;
}

/** A version of a supplier's details, as its signed state says: never its contacts, which contactsOf opens. */
export interface VersionRecord {
  readonly id: string;
  readonly supplierId: string;
  readonly version: number;
  readonly displayName: string;
  /** Which contacts it holds: `phone`, then `email` and `licence` when given. */
  readonly contacts: string;
  /** Since when its phone is the supplier's: carried over from version to version while it is the same. */
  readonly phoneSince: Date;
  readonly source: { readonly kind: SourceKind; readonly ref: string };
  /** The membership of the member who entered it, and when. */
  readonly enteredBy: string;
  readonly enteredAt: Date;
  /** The beneficiary registration that gave its payee reference, the reference and the partner's masked hint (E2), or null. */
  readonly registrationId: string | null;
  readonly beneficiaryRef: string | null;
  readonly payeeHint: string | null;
}

/** A version read by its ID and verified, of the supplier asked about; missing; or tampered with. */
export type VersionCheck =
  | { readonly outcome: 'found'; readonly version: VersionRecord }
  | { readonly outcome: 'missing' }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign };

/** The version's record from its verified fields, or undefined when one isn't of its kind. */
function versionRecordOf(id: string, fields: ReadonlyMap<string, string | null>): VersionRecord | undefined {
  const supplierId = fields.get('supplier_id');
  const version = wholeOf(fields.get('version'));
  const displayName = fields.get('display_name');
  const contacts = fields.get('contacts');
  const phoneSince = timeOf(fields.get('phone_since'));
  const sourceKind = oneOf(SOURCE_KINDS, fields.get('source_kind'));
  const sourceRef = fields.get('source_ref');
  const enteredBy = fields.get('entered_by');
  const enteredAt = timeOf(fields.get('entered_at'));
  const registrationId = fields.get('registration_id');
  const beneficiaryRef = fields.get('beneficiary_ref');
  const payeeHint = fields.get('payee_hint');
  if (
    typeof supplierId !== 'string' ||
    typeof version !== 'number' ||
    typeof displayName !== 'string' ||
    typeof contacts !== 'string' ||
    !(phoneSince instanceof Date) ||
    sourceKind === undefined ||
    typeof sourceRef !== 'string' ||
    typeof enteredBy !== 'string' ||
    !(enteredAt instanceof Date) ||
    registrationId === undefined ||
    beneficiaryRef === undefined ||
    payeeHint === undefined
  ) {
    return undefined;
  }
  return {
    id,
    supplierId,
    version,
    displayName,
    contacts,
    phoneSince,
    source: { kind: sourceKind, ref: sourceRef },
    enteredBy,
    enteredAt,
    registrationId,
    beneficiaryRef,
    payeeHint,
  };
}

/**
 * The version, by its ID, read (`share`) and verified in the caller's
 * transaction, which must be withSignedStates' for its organisation: found
 * only as a version of `supplierId`, so a version of another supplier is
 * none of this one's. Tampered with, the alarm is raised and the
 * organisation held; anything but `found` grants nothing. Taken after its
 * supplier, as the lock order has it.
 */
export async function versionOf(
  tx: SuppliersTransaction,
  states: SignedStates,
  key: SupplierKey,
  supplierId: string,
): Promise<VersionCheck> {
  return versionIn(key.id, await states.verifiedState(tx, SUPPLIER_VERSIONS, key, 'share'), supplierId);
}

/** The version a verified state holds: the table's checks hold each field to its kind, and the seal to what was written. */
function versionVerified(id: string, fields: ReadonlyMap<string, string | null>): VersionRecord {
  const version = versionRecordOf(id, fields);
  if (version === undefined) {
    throw new Error(`A verified supplier version holds a field that isn't one of its own: ${id}`);
  }
  return version;
}

/** The version its check holds, found only as a version of `supplierId` (versionOf). */
function versionIn(id: string, state: StateCheck, supplierId: string): VersionCheck {
  if (state.outcome !== 'verified') return state;
  const version = versionVerified(id.toLowerCase(), state.fields);
  if (version.supplierId !== supplierId.toLowerCase()) return { outcome: 'missing' };
  return { outcome: 'found', version };
}

/** A version's contacts won't open: changed past the app, or a key this process doesn't hold. Never names them. */
export class SupplierContactsUnreadable extends Error {
  constructor(versionId: string, options?: ErrorOptions) {
    super(`A supplier version's contacts won't open: ${versionId}`, options);
    this.name = 'SupplierContactsUnreadable';
  }
}

/**
 * The version's contacts, decrypted, from a version the caller read through
 * its signed state (versionOf) in this transaction. A contact its sealed
 * `contacts` says it holds but the row has lost, or one that won't open,
 * throws SupplierContactsUnreadable. (One planted where it says none needs
 * no check of its own: nothing was ever encrypted for that version and kind,
 * so it doesn't open.)
 */
export async function contactsOf(
  tx: SuppliersTransaction,
  keys: KeyProvider,
  orgId: string,
  version: VersionRecord,
): Promise<SupplierContacts> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- the encrypted contacts, no authority field: each opens only with its own row's IDs and kind, and the caller read the row through its signed state first
    .selectFrom(SUPPLIER_VERSIONS.table)
    .select(['phone_ciphertext', 'email_ciphertext', 'licence_ciphertext', 'contacts_key_version'])
    .where('org_id', '=', orgId)
    .where('id', '=', version.id)
    .executeTakeFirstOrThrow();
  const key = { orgId, versionId: version.id };
  const held = new Set(version.contacts.split(' '));
  const open = (kind: ContactKind, ciphertext: Buffer | null): string | null => {
    if (ciphertext === null) {
      if (held.has(kind)) throw new SupplierContactsUnreadable(version.id);
      return null;
    }
    try {
      return keys
        .decrypt(
          'field-encryption',
          { keyVersion: row.contacts_key_version, ciphertext },
          contactAssociatedData(key, kind),
        )
        .toString('utf8');
    } catch (error) {
      if (error instanceof KeyError) throw new SupplierContactsUnreadable(version.id, { cause: error });
      throw error;
    }
  };
  const phone = open('phone', row.phone_ciphertext);
  if (phone === null) throw new SupplierContactsUnreadable(version.id);
  return {
    phone,
    email: open('email', row.email_ciphertext),
    tradeLicence: open('licence', row.licence_ciphertext),
  };
}

/** A supplier as a list shows it: its signed state, with its current version's name. */
export interface SupplierShown extends SupplierRecord {
  readonly displayName: string;
}

/** The most suppliers a page gives. */
export const MOST_SUPPLIERS_A_PAGE = 50;

/**
 * A page of the organisation's suppliers, in order of ID, read (`share`) and
 * verified together, then their current versions together, in the caller's
 * transaction, which must be withSignedStates' for it: at most `limit` (1 to
 * MOST_SUPPLIERS_A_PAGE) after the supplier `after`, with the ID to ask the
 * next page after, or null at the end; or tampered with, at the first
 * supplier that is, else the first version, and then no page at all. The same
 * few statements however many suppliers it holds.
 */
export async function suppliersPage(
  tx: SuppliersTransaction,
  states: SignedStates,
  orgId: string,
  page: PageAsked,
): Promise<
  | {
      readonly outcome: 'listed';
      readonly suppliers: readonly SupplierShown[];
      readonly next: string | null;
      readonly unchecked: readonly string[];
    }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign }
> {
  const listed = await verifiedPage(
    tx,
    states,
    SUPPLIERS,
    orgId,
    page,
    { most: MOST_SUPPLIERS_A_PAGE, rows: 'suppliers' },
    (verified) =>
      suppliersShown(
        tx,
        states,
        orgId,
        verified.map(({ id, state }) => supplierFrom(id, state)),
      ),
  );
  return listed.outcome === 'tampered'
    ? listed
    : { outcome: 'listed', suppliers: listed.items, next: listed.next, unchecked: listed.unchecked };
}

/**
 * Verified suppliers with the names their current versions give them, the
 * versions verified together (each locked `share`), a supplier whose version
 * can't be checked now (a backlog of events, logged as an error) left out and
 * named in `unchecked`, never the whole answer refused (A1b, Phase 3 B3b);
 * tampered with, at the first version that is.
 */
async function suppliersShown(
  tx: SuppliersTransaction,
  states: SignedStates,
  orgId: string,
  suppliers: readonly SupplierRecord[],
): Promise<PageShown<SupplierShown>> {
  const versionIds = suppliers.map(({ currentVersionId }) => currentVersionId);
  const versions = await states.pageStates(tx, SUPPLIER_VERSIONS, orgId, versionIds);
  const items: SupplierShown[] = [];
  const unchecked: string[] = [];
  for (const supplier of suppliers) {
    const id = supplier.currentVersionId;
    const check = checkOf(versions, id);
    if (check.outcome === 'backlog') {
      unchecked.push(supplier.id);
      continue;
    }
    const current = versionIn(id, check, supplier.id);
    if (current.outcome === 'tampered') return current;
    // A verified supplier's current version is its own (0032's key, checked at commit): none is past the app.
    if (current.outcome === 'missing')
      throw new Error(`A verified supplier has no current version of its own: ${supplier.id}`);
    items.push({ ...supplier, displayName: current.version.displayName });
  }
  return { outcome: 'shown', items, unchecked };
}

/**
 * The suppliers named, verified together with their current versions (each
 * locked `share`) and named by them, by ID in lower case, in the caller's
 * transaction, which must be withSignedStates' for the organisation: for a
 * list naming the suppliers its own verified rows point to (Phase 3 B3). One
 * not there (S206 V8: never thrown for, so one row can't fail a whole list)
 * is in `missing`, for the caller to judge by what its row was sealed with.
 * One that can't be checked now, or whose version can't, is in `stuck` (A1b:
 * the list shows the rest); tampered with, at the first that is.
 */
export async function suppliersNamed(
  tx: SuppliersTransaction,
  states: SignedStates,
  orgId: string,
  ids: readonly string[],
): Promise<
  | {
      readonly outcome: 'named';
      readonly suppliers: ReadonlyMap<string, SupplierShown>;
      readonly stuck: ReadonlySet<string>;
      readonly missing: ReadonlySet<string>;
    }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign }
> {
  const checks = await states.pageStates(tx, SUPPLIERS, orgId, ids);
  const suppliers: SupplierRecord[] = [];
  const stuck = new Set<string>();
  const missing = new Set<string>();
  for (const [id, check] of checks) {
    if (check.outcome === 'tampered') return check;
    if (check.outcome === 'missing') missing.add(id);
    else if (check.outcome === 'backlog') stuck.add(id);
    else suppliers.push(supplierFrom(id, check));
  }
  const shown = await suppliersShown(tx, states, orgId, suppliers);
  if (shown.outcome === 'tampered') return shown;
  for (const id of shown.unchecked ?? []) stuck.add(id);
  return {
    outcome: 'named',
    suppliers: new Map(shown.items.map((supplier) => [supplier.id, supplier])),
    stuck,
    missing,
  };
}

/**
 * The supplier versions named, verified together (each locked `share`), by ID
 * in lower case, in the caller's transaction, which must be withSignedStates'
 * for the organisation: for a list naming the versions its own verified rows
 * point to (the details each payment was handed off to pay, Phase 6 C1), so
 * one missing is a bug and throws. One that can't be checked now is in
 * `stuck` (A1b: the list shows the rest); tampered with, at the first that is.
 */
export async function versionsNamed(
  tx: SuppliersTransaction,
  states: SignedStates,
  orgId: string,
  ids: readonly string[],
): Promise<
  | {
      readonly outcome: 'named';
      readonly versions: ReadonlyMap<string, VersionRecord>;
      readonly stuck: ReadonlySet<string>;
    }
  | { readonly outcome: 'tampered'; readonly sign: TamperSign }
> {
  const checks = await states.pageStates(tx, SUPPLIER_VERSIONS, orgId, ids);
  const versions = new Map<string, VersionRecord>();
  const stuck = new Set<string>();
  for (const [id, check] of checks) {
    if (check.outcome === 'tampered') return check;
    if (check.outcome === 'missing') throw new Error(`A supplier version a verified row names is missing: ${id}`);
    if (check.outcome === 'backlog') stuck.add(id);
    else versions.set(id, versionVerified(id, check.fields));
  }
  return { outcome: 'named', versions, stuck };
}

/**
 * The supplier's next version number (E2-2), in one statement: one past the
 * highest it has, a withdrawn change's included, since a version is made
 * once and keeps its number (0032's `one_number_a_version`). A
 * number alone, deciding nothing: a version holding a number taken is
 * refused by that key, and its payee is staged only past the version paid
 * now (stagePayeeChange).
 */
export async function nextVersionNumber(tx: SuppliersTransaction, orgId: string, supplierId: string): Promise<number> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a number alone, never an authority field; the table's key refuses one taken
    .selectFrom(SUPPLIER_VERSIONS.table)
    .select(sql<number>`coalesce(pg_catalog.max(version), 0)::int + 1`.as('next'))
    .where('org_id', '=', orgId)
    .where('supplier_id', '=', supplierId)
    .executeTakeFirstOrThrow();
  return row.next;
}

/** The most suppliers an organisation may add in any 24 hours (partner, S71): their records are never retired (the B8-1 lesson). */
export const MOST_SUPPLIERS_ADDED_A_DAY = 100;

/**
 * Takes the organisation's lock for adding suppliers until the transaction
 * ends, so two adds at once can't both take the last of the day's budget.
 * Taken right after the idempotency key's claim, before any row lock.
 */
export async function oneSupplierAddAtATime(tx: SuppliersTransaction, orgId: string): Promise<void> {
  await holdTransactionLock(tx, 'suppliers', orgId);
}

/** How many suppliers the organisation added after `since`: the day's budget's count (E1-2), in one statement. */
export async function suppliersAddedSince(tx: SuppliersTransaction, orgId: string, since: Date): Promise<number> {
  const row = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- a count alone, for a budget; no supplier is decided on from it
    .selectFrom(SUPPLIERS.table)
    .select(sql<number>`pg_catalog.count(*)::int`.as('added'))
    .where('org_id', '=', orgId)
    .where('created_at', '>', since)
    .executeTakeFirstOrThrow();
  return row.added;
}

/**
 * The organisation's suppliers with a version paid to any of these payees, in
 * one statement (5B3b: whom a bank consent's listed payees name): IDs alone,
 * deciding nothing, as a caller reads each supplier and its version in force
 * through their signed states before it counts. None asked, none read.
 */
export async function suppliersPaidTo(
  tx: SuppliersTransaction,
  orgId: string,
  beneficiaryRefs: readonly string[],
): Promise<readonly string[]> {
  if (beneficiaryRefs.length === 0) return [];
  const rows = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- IDs alone, never an authority field; a caller reads each supplier and its version through their signed states
    .selectFrom(SUPPLIER_VERSIONS.table)
    .select('supplier_id')
    .distinct()
    .where('org_id', '=', orgId)
    .where('beneficiary_ref', 'in', [...beneficiaryRefs])
    .orderBy('supplier_id')
    .execute();
  return rows.map(({ supplier_id }) => supplier_id);
}

/**
 * Which of `ids` are the organisation's suppliers, in one statement (Phase 2
 * B2: a mandate's allow-list names its own suppliers only): IDs alone,
 * deciding nothing about paying one, which reads each through its signed
 * state when it comes to it.
 */
export async function suppliersFound(
  tx: SuppliersTransaction,
  orgId: string,
  ids: readonly string[],
): Promise<readonly string[]> {
  if (ids.length === 0) return [];
  const rows = await tx
    // eslint-disable-next-line agentx/authority-tables-through-signed-state -- IDs alone, never an authority field; a payment reads each supplier through its signed state
    .selectFrom(SUPPLIERS.table)
    .select('id')
    .where('org_id', '=', orgId)
    .where('id', 'in', ids)
    .execute();
  return rows.map(({ id }) => id);
}
