// Registering a payee through Spare (Phase 5 slice 5C; research §6; Spare's
// docs, guides/verification/beneficiary-verification-uae; plan F8).
//
// Spare keeps no payee register and has no hosted payee form: its only
// pass-through step is the name check, `POST /verifications/beneficiary`
// (server to server, no consent, no signature). So registering a payee here
// is (an assumption to confirm with Spare, recorded in the slice's PR):
// - the name check of the IBAN a person typed against the name they gave:
//   MATCH, PROBABLE/REVIEW (partly), NO_MATCH, or ERROR (the bank couldn't
//   say); a 204 or a request Spare calls wrong means no account the rail can
//   pay (`invalid_details`); an account its bank says is blocked is refused
//   `account_blocked`;
// - then a payee of the adapter's own, its reference opaque and ours: Spare's
//   creditor IDs are per consent, so the payee's reference has to outlive them.
// The IBAN goes to Spare in this request and nowhere else: Agent X never
// keeps it (ADR-014 §3). 5B3b: how the IBAN reaches the next consent that
// names this payee is the renewal's to settle; nothing here keeps it for that.
//
// The same registration ID again answers as the first did, from our record,
// whatever details come with it (BEN-6): Spare is asked once.
import { accountHint, withoutAccountNumbers } from '../../domain/account-numbers.ts';
import { PARTNER_IDEMPOTENCY_KEY } from '../../domain/payments.ts';
import {
  type BeneficiaryOutcome,
  type BeneficiaryRef,
  type BeneficiaryRegistration,
  RailUnavailable,
} from '../../domain/rail.ts';
import type { SpareHttp } from './spare-http.ts';
import { compacted, isRecord, isText } from './spare-json.ts';
import type { SpareRecords, SpareRegistrationBody } from './spare-records.ts';
import { accountBlocked, spareNameCheck } from './spare-status.ts';

/** The longest masked name kept: the bank's, as Spare passes it on (`YAH*** ABDU*** KARE***`). */
const MOST_MASKED_NAME = 140;

export interface SparePayeeOptions {
  readonly http: SpareHttp;
  readonly records: SpareRecords;
  readonly clock: { now(): Date };
  readonly ids: { next(): string };
}

const outcomeOf = (organizationId: string, registrationId: string, kept: SpareRegistrationBody): BeneficiaryOutcome =>
  kept.kind === 'refused'
    ? kept
    : {
        kind: 'registered',
        beneficiary: {
          organizationId,
          registrationId,
          beneficiaryRef: kept.beneficiaryRef,
          // Spare's creditor IDs are per consent: no identity holds for the account across them (R-13).
          payeeIdentity: null,
          nameCheck: kept.nameCheck,
          maskedName: kept.maskedName,
          hint: kept.hint,
          registeredAt: new Date(kept.registeredAt),
        },
      };

export function createSparePayees({ http, records, clock, ids }: SparePayeeOptions) {
  /** Spare's name check of the payee, read into what the registration records. */
  async function nameChecked(iban: string, name: string): Promise<SpareRegistrationBody> {
    const answer = await http.call({
      method: 'POST',
      path: '/verifications/beneficiary',
      body: { iban: compacted(iban), beneficiaryName: name },
    });
    if (!answer.ok) {
      // Spare calling the request wrong, or the account unknown, is no account it can check: nothing else is known.
      if (answer.code === 'invalid_argument' || answer.code === 'not_found') {
        return { kind: 'refused', reason: 'invalid_details' };
      }
      throw new RailUnavailable();
    }
    // The standard's 204: the IBAN names no account the bank knows.
    if (answer.status === 204) return { kind: 'refused', reason: 'invalid_details' };
    if (!isRecord(answer.data)) throw new RailUnavailable();
    const { result, beneficiaryName, accountStatus } = answer.data;
    if (accountBlocked(accountStatus)) return { kind: 'refused', reason: 'account_blocked' };
    return {
      kind: 'registered',
      beneficiaryRef: `spare-payee-${ids.next()}`,
      nameCheck: spareNameCheck(result),
      maskedName: isText(beneficiaryName, MOST_MASKED_NAME) ? beneficiaryName : null,
      hint: accountHint(iban),
      registeredAt: clock.now().toISOString(),
    };
  }

  return {
    async register(input: BeneficiaryRegistration): Promise<BeneficiaryOutcome> {
      const { organizationId, registrationId } = input;
      if (!PARTNER_IDEMPOTENCY_KEY.test(registrationId)) {
        throw new RangeError('A registration ID is 1 to 40 characters, with no spaces');
      }
      if (input.route !== 'pass_through') throw new RangeError('Spare has no hosted payee form');
      const held = await records.get('registration', organizationId, registrationId);
      if (held !== undefined) return outcomeOf(organizationId, registrationId, held);
      const { iban, name } = input.payee;
      // The last line (ADR-014 §3): nothing kept or answered holds the account's number.
      const checked = withoutAccountNumbers(await nameChecked(iban, name), [iban]);
      return outcomeOf(
        organizationId,
        registrationId,
        await records.add('registration', organizationId, registrationId, checked),
      );
    },

    async state({ organizationId, registrationId }: BeneficiaryRef): Promise<BeneficiaryOutcome> {
      const held = await records.get('registration', organizationId, registrationId);
      return held === undefined
        ? { kind: 'refused', reason: 'unknown' }
        : outcomeOf(organizationId, registrationId, held);
    },
  };
}
