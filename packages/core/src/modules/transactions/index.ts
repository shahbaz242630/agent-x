// The transactions module (ADR-004; PRD §3 `Transaction`, §4.3; Phase 4 B3):
// a handed-off request's transaction, the single source of truth for its
// outcome, opened in the hand-off's Tx A and moved by the partner's answers;
// and an admin's proposal to mark an UNKNOWN one failed (0066, gate H10) or
// paid (0130, LP11).
export { isSettled, TRANSACTION, type TransactionEvent, type TransactionStatus } from './domain/transaction.ts';
export { FAILURE_PROPOSAL, type FailureProposalStatus, PAID_PROPOSAL } from './domain/failure-proposal.ts';
export {
  FAILURE_PROPOSALS,
  type FailureProposalRecord,
  type MarkedPaid,
  markedPaid,
  moveProposal,
  type OpenProposal,
  openMarkOf,
  openProposalOf,
  PAID_PROPOSALS,
  proposalOf,
  type ProposalTable,
  proposalTableOf,
  proposeFailure,
  proposeMark,
} from './infrastructure/failure-proposals.ts';
export {
  consentInFlight,
  moveTransaction,
  noteTransactionFacts,
  openTransaction,
  type PaymentCheck,
  paymentsOfRequests,
  type ProviderFacts,
  TRANSACTIONS,
  transactionDueAfter,
  transactionDueNow,
  transactionFrom,
  transactionOf,
  type TransactionRecord,
  underWaySince,
} from './infrastructure/transactions.ts';
export type { PaymentsTables, TransactionsTables } from './infrastructure/tables.ts';
