// The mandates module (ADR-004, PRD §3 `Mandate` / `MandateEvidence`, §4.1;
// Phase 2 B): the spending authority an organisation gives one of its agents,
// and the versions of its terms, both authority tables read through their
// signed states (B1). Drafting and reading them (B2), accepting them (B3),
// and finding those past their end (B4); their use cases composed in the API.
export {
  CONSENT_LIMITS,
  type ConsentLimits,
  DEFAULT_SPLIT_WINDOW_HOURS,
  isEnded,
  MANDATE,
  type MandateStatus,
  MOST_ALLOWED_SUPPLIERS,
  OVER_LIMIT,
  type OverLimit,
  SPLIT_WINDOW_HOURS,
} from './domain/mandate.ts';
export {
  type ConsentAllows,
  consentCheck,
  mostOnePayment,
  type MandateTerms,
  mandateTerms,
  MandateTermsRefused,
  PURPOSE_MOST,
} from './domain/terms.ts';
export {
  draftMandate,
  draftsSince,
  draftVersion,
  type MandateRecord,
  type MandateShown,
  mandateOf,
  mandatesPage,
  type MandateVersionRecord,
  mandateVersionOf,
  MOST_DRAFTS_A_DAY,
  MOST_MANDATES_A_PAGE,
  oneDraftAtATime,
  openMandateGathered,
  openMandateOfAgent,
  VERSION_DRAFTED,
} from './infrastructure/drafts.ts';
export { acceptDraft, agentOfMandate, mandatesOfAgent } from './infrastructure/acceptance.ts';
export {
  OVER_CAP,
  type OverCap,
  POLICY_SCOPES,
  type PolicyRules,
  PolicyRulesRefused,
  type PolicyScope,
  policyRules,
  widerThanMandate,
} from './domain/policy.ts';
export {
  allowedCurrencyRead,
  currencyAllowed,
  MOST_POLICY_CHANGES_A_DAY,
  onePolicyChangeAtATime,
  policyChangesSince,
  policyOf,
  type PolicyRecord,
  type PolicyVersionRecord,
  policyVersionOf,
  rulesHash,
  setPolicy,
} from './infrastructure/policies.ts';
export { mandateExpiryDue, mandatesPastTheirEnd } from './infrastructure/expiry.ts';
export { MANDATE_VERSIONS, MANDATES, POLICIES, POLICY_VERSIONS } from './infrastructure/mandates.ts';
export type { MandatesTables } from './infrastructure/tables.ts';
