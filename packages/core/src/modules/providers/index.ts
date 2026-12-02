// The providers module (ADR-004 §8, PRD §6; Phase 1 D1): the payment
// partner's adapter contract, its fake, and the checks every adapter's
// answers pass, and since Phase 4 B2 its payments (payments.ts). The only
// module that knows a partner's API; `funding-sources`, `suppliers` and the
// hand-off see only its normalised answers.
export {
  AccountNumberLeak,
  accountHint,
  holdsAnAccountNumber,
  holdsAnIban,
  isUaeIban,
  withoutAccountNumbers,
} from './domain/account-numbers.ts';
export {
  type ApprovedPaymentIntent,
  type ExecutionLookup,
  PARTNER_IDEMPOTENCY_KEY,
  type PartnerExecutionRef,
  type PaymentExecution,
  type PaymentState,
  paymentStateOf,
  RAIL_PAYMENT_REFERENCE,
  type SubmissionResult,
} from './domain/payments.ts';
export { KEPT_STATUS_WORDS, keptWordState } from './domain/kept-status-words.ts';
export { PAYMENT_BLOCKS, type PaymentBlock, uaeBlockOf } from './domain/uae-reject-codes.ts';
export {
  UAE_PAYMENT_RAILS,
  UAE_PAYMENT_STATUSES,
  type UaePaymentRail,
  type UaePaymentStatus,
  uaePaymentState,
} from './domain/uae-payment-status.ts';
export {
  type EventCheck,
  type EventHeaders,
  type EventReference,
  type EventRefusal,
  MOST_EVENT_BYTES,
  type PartnerEvent,
} from './domain/events.ts';
export {
  BENEFICIARY_ROUTES,
  type BeneficiaryOutcome,
  type BeneficiaryRef,
  type BeneficiaryRegistration,
  type BeneficiaryRoute,
  type BeneficiaryState,
  type ConsentControls,
  type ConsentPayees,
  ConsentRenewalRefused,
  type FinancialRailAdapter,
  type FundingSourceState,
  isPartnerPage,
  limitsInAccountCurrency,
  type LinkContext,
  type LinkOutcome,
  PARTNER_NAME,
  payeeCovered,
  type PartnerIdentity,
  type PartnerLinkSession,
  type PayeeDetails,
  type PayeeNameCheck,
  type RailCapabilities,
  RailUnavailable,
  type RenewalContext,
  type RenewalRefusal,
  SOURCE_AVAILABILITIES,
  type SourceAvailability,
  type SourceLookup,
  type SourceRef,
  type SourceSummary,
} from './domain/rail.ts';
export {
  type ApproveOptions,
  createFakeRail,
  type FakeBank,
  type FakeBankAccount,
  type FakeBankRefusal,
  FakeBankRefused,
  type FakeRail,
  type FakeRailOptions,
  USUAL_CONTROLS,
} from './infrastructure/fake-rail.ts';
export { type RailAccount, SANDBOX_ACCOUNTS } from './infrastructure/sandbox-accounts.ts';
export { BLOCKED_IBAN } from './infrastructure/fake-payees.ts';
export {
  FAKE_EVENT_WINDOW_MS,
  FAKE_SIGNATURE_HEADER,
  type FakeMessage,
  type SignedMessage,
} from './infrastructure/fake-events.ts';
export { createDatabaseRecords, type FakePartnerTables } from './infrastructure/fake-records.ts';
