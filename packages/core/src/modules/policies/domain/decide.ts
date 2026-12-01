// The decision engine (PRD §5.2; BRD BR-06, BR-07; ADR-006 §7; ADR-014 §8;
// partner decision 5, Phase 2 C2): one spend request against the mandate in
// force and the two policies over it, the organisation's and the mandate's.
// Pure and deterministic: everything it weighs is passed in, read by the
// caller under ADR-006's locks; the simulator (C4) calls it the same way.
//
// Deny by default. Every check that fails adds its reason code, and the
// decision is the strictest of them: DENY, then REQUIRE_NEW_MANDATE, then
// REQUIRE_APPROVAL, then ALLOW. So an ended mandate is always DENY, and an
// approval can never allow more than the mandate.
//
// - Over the mandate's own per-order or monthly limit: REQUIRE_NEW_MANDATE,
//   or REQUIRE_APPROVAL (an admin's, decision 23) when its version chose so
//   and the request is within the bank consent, in its currency: per payment
//   where it sets a limit, per month where it sets one by the month (a blank
//   limit, 5A2, is none to be past). Past the consent the bank would
//   refuse it: REQUIRE_NEW_MANDATE with MANDATE_LIMIT_PAST_CONSENT beside it,
//   whatever the choice, as no rule the team set made it so (decision 18).
// - Per-order cap, approval threshold, supplier list: each policy narrows on
//   its own, so the tightest of the three always applies.
// - The monthly cap per agent (decision 5): the mandate's policy's if it sets
//   one, higher or lower, else the organisation's. Over it is DENY; the
//   mandate's own monthly limit still binds above it. No hidden default
//   (Phase 3 decision 15, E2): until an admin has chosen the organisation's,
//   an amount or none, every request is DENY (ORG_MONTHLY_CAP_NOT_SET); with
//   none chosen, only a mandate's policy and its own monthly limit cap it.
// - The month's total is the agent's under every mandate (decision 4), every
//   reservation but a released one (ADR-006 §8).
//
// Free text (the purpose, the order reference's wording) is never weighed:
// the duplicate check comes in as the caller's finding (SEC-AG-14).
import { type Money, plus, type ReasonCode, withinLimit } from '../../../shared-kernel/index.ts';

export const DECISIONS = ['DENY', 'REQUIRE_NEW_MANDATE', 'REQUIRE_APPROVAL', 'ALLOW'] as const;
/** Strictest first: a decision's place in DECISIONS is its precedence. */
export type Decision = (typeof DECISIONS)[number];

/** What a policy's per-order cap does to an order over it: refuse it, or send it for approval. */
export type OverCap = 'DENY' | 'REQUIRE_APPROVAL';

/** What the mandate's version does to a request over its own limits (decision 23): the mandates module's OverLimit. */
export type MandateOverLimit = 'refuse' | 'approval';

/**
 * The bank consent's limits an approval over the mandate's own may go to, in
 * its currency: per payment, null where the bank set none (slice 5A2), and
 * per month, null where it set none or counts by another period.
 */
export interface ConsentCeiling {
  readonly currency: string;
  readonly maxPayment: Money | null;
  readonly maxMonth: Money | null;
}

/** The request as the agent made it, its amounts already Money (A1). */
export interface SpendAsked {
  readonly amount: Money;
  readonly supplierId: string;
  readonly fundingSourceId: string;
}

/** The agent's mandate and the terms of its version in force. */
export interface MandateInForce {
  readonly id: string;
  readonly agentId: string;
  readonly status: string;
  readonly versionId: string;
  readonly perOrderLimit: Money;
  readonly monthlyLimit: Money;
  readonly approvalThreshold: Money;
  /** Lower case, as a version keeps them. */
  readonly supplierIds: readonly string[];
  readonly fundingSourceId: string;
  readonly splitCheck: boolean;
  readonly endsAt: Date | null;
  /** Over its own limits (decision 23): a version drafted before E9 is weighed as refuse. */
  readonly overLimit: MandateOverLimit;
}

/** A policy's version in force: each rule null where it sets none. */
export interface PolicyRules {
  readonly versionId: string;
  readonly perOrderCap: { readonly cap: Money; readonly over: OverCap } | null;
  readonly monthlyCap: Money | null;
  readonly approvalThreshold: Money | null;
  /** Lower case, as a version keeps them. */
  readonly supplierIds: readonly string[] | null;
}

/** Everything a decision weighs. */
export interface DecisionInput {
  readonly request: SpendAsked;
  /** When it is decided: the server's clock, never a time the agent sends, as it decides whether the mandate has ended. */
  readonly now: Date;
  readonly agent: { readonly id: string; readonly status: string };
  /** The agent's open mandate, or null for none. */
  readonly mandate: MandateInForce | null;
  /** The supplier's status, or null when it isn't the organisation's. */
  readonly supplierStatus: string | null;
  /** Whether the source may fund now: ACTIVE both here and at the partner, before its consent's expiry. */
  readonly sourceMayFund: boolean;
  readonly organizationPolicy: PolicyRules | null;
  /** Whether an admin has chosen the organisation's monthly cap, an amount or none (E2): never, every request is DENY. */
  readonly organizationCapChosen: boolean;
  readonly mandatePolicy: PolicyRules | null;
  /** What the agent holds or spent this month (the mandate's zone's), every reservation but a released one. */
  readonly monthSpent: Money;
  /** The same supplier's other open requests in the split window (whole hours, from the start of the hour it begins in: GM-1b): counted only when the mandate's split check is on. */
  readonly splitOpen: Money;
  /** Whether an open, unknown or paid request already claims this supplier and order reference (D3). */
  readonly duplicateOrder: boolean;
  /** Whether an open claim's order, in another form, the rail would carry alike (decision 11a). */
  readonly possibleDuplicate: boolean;
  /** The source's bank consent, or null for no source of the organisation's: nothing over the mandate's limits goes to approval then. */
  readonly consent: ConsentCeiling | null;
}

/** Where the monthly cap per agent came from: `none` chosen, or `not-set` (no cap, every request DENY). */
export const MONTHLY_CAP_FROM = ['mandate-policy', 'organization-policy', 'none', 'not-set'] as const;
export type MonthlyCapFrom = (typeof MONTHLY_CAP_FROM)[number];

export interface DecisionMade {
  readonly decision: Decision;
  /** Every failing check's code, each once, in the order checked; none for ALLOW. */
  readonly reasons: readonly ReasonCode[];
  /** The exact versions weighed, for the evidence (PRD §5.2). */
  readonly versions: {
    readonly mandate: string | null;
    readonly organizationPolicy: string | null;
    readonly mandatePolicy: string | null;
  };
  readonly monthlyCapFrom: MonthlyCapFrom;
}

/** The mandate's own limits (decision 23): past them only an admin approves, and the agent is never told on an approval. */
export const MANDATE_LIMIT_CODES: readonly ReasonCode[] = ['MANDATE_ORDER_LIMIT', 'MANDATE_MONTHLY_LIMIT'];

/** Which decision each reason makes. */
const DECIDES: Readonly<Partial<Record<ReasonCode, Decision>>> = {
  MANDATE_ORDER_LIMIT: 'REQUIRE_NEW_MANDATE',
  MANDATE_MONTHLY_LIMIT: 'REQUIRE_NEW_MANDATE',
  MANDATE_LIMIT_PAST_CONSENT: 'REQUIRE_NEW_MANDATE',
  APPROVAL_THRESHOLD: 'REQUIRE_APPROVAL',
  AGGREGATE_THRESHOLD: 'REQUIRE_APPROVAL',
  POSSIBLE_DUPLICATE_ORDER: 'REQUIRE_APPROVAL',
};

/** The request against the mandate and its policies: the decision, every failing reason and the versions weighed. */
export function decide(input: DecisionInput): DecisionMade {
  const { mandate, organizationPolicy, mandatePolicy } = input;
  const policies = [organizationPolicy, mandatePolicy].filter((p) => p !== null);
  const monthly = monthlyCapOf(organizationPolicy, mandatePolicy, input.organizationCapChosen);
  const failed: { code: ReasonCode; decision: Decision }[] = [];
  const fail = (code: ReasonCode, decision: Decision = DECIDES[code] ?? 'DENY'): void => {
    failed.push({ code, decision });
  };

  statusChecks(input, fail);
  const inForce = mandate !== null && mandateInForce(input, mandate);
  if (!inForce) fail('MANDATE_NOT_IN_FORCE');
  const supplierId = input.request.supplierId.toLowerCase();
  if (policies.some((p) => p.supplierIds !== null && !p.supplierIds.includes(supplierId))) {
    fail('POLICY_SUPPLIER_NOT_ALLOWED');
  }
  // Amounts are weighed only against a mandate in force, and only when every one is in its currency:
  // two currencies are never compared, and a policy or total in another one denies rather than throws.
  if (inForce) {
    if (!mandate.supplierIds.includes(supplierId)) fail('SUPPLIER_NOT_ALLOWED');
    if (input.request.fundingSourceId.toLowerCase() !== mandate.fundingSourceId) fail('SOURCE_NOT_MANDATED');
    const weighed = [
      input.request.amount,
      input.monthSpent,
      input.splitOpen,
      // The monthly cap among them: it is always a policy's (E2).
      ...policies.flatMap(amountsOf),
    ];
    if (weighed.every(({ currency }) => currency === mandate.perOrderLimit.currency)) {
      amountChecks(input, mandate, policies, monthly.cap, fail);
    } else fail('CURRENCY_NOT_ALLOWED');
  }

  const decision = DECISIONS.find((d) => failed.some((f) => f.decision === d)) ?? 'ALLOW';
  return {
    decision,
    reasons: [...new Set(failed.map(({ code }) => code))],
    versions: {
      mandate: mandate?.versionId ?? null,
      organizationPolicy: organizationPolicy?.versionId ?? null,
      mandatePolicy: mandatePolicy?.versionId ?? null,
    },
    monthlyCapFrom: monthly.from,
  };
}

/**
 * The reasons an agent is shown (partner decision 11c, widened S102): on a
 * refusal (DENY, REQUIRE_NEW_MANDATE), only those that made it, so a request
 * refused for nothing it holds never tells the agent where its hidden approval
 * line or caps lie; on an approval, all of them but the mandate's own limits
 * (partner, S121): one sent for approval past them (decision 23) never tells
 * the agent that asking past its limits can still work. Past the per-order
 * limit it is past the approval threshold too, which it is shown. The evidence
 * and the team keep the full list.
 */
export function reasonsShownToAgent(decision: Decision, reasons: readonly ReasonCode[]): readonly ReasonCode[] {
  if (decision !== 'DENY' && decision !== 'REQUIRE_NEW_MANDATE') {
    return reasons.filter((code) => !MANDATE_LIMIT_CODES.includes(code));
  }
  // A policy's order cap denies or asks approval as the policy says, which the record doesn't keep: shown only
  // when nothing else could have denied, so it denied.
  const made = reasons.filter((code) => code !== 'POLICY_ORDER_CAP' && (DECIDES[code] ?? 'DENY') === decision);
  if (made.length > 0 || decision !== 'DENY') return made;
  return reasons.filter((code) => code === 'POLICY_ORDER_CAP');
}

type Fail = (code: ReasonCode, decision?: Decision) => void;

/** More than the limit: exactly at it passes. */
const over = (amount: Money, limit: Money): boolean => !withinLimit(amount, limit);

/** Every amount a policy sets. */
const amountsOf = (p: PolicyRules): Money[] =>
  [p.perOrderCap?.cap ?? null, p.monthlyCap, p.approvalThreshold].filter((m) => m !== null);

/**
 * The monthly cap per agent: none until the admin has chosen the
 * organisation's (E2: nothing is spent then), else the mandate's policy's,
 * else the organisation's, else none, as chosen (decision 5). Also what a
 * mandate shows its agent held to (C3c, partner S92: never quiet).
 */
export function monthlyCapOf(
  organizationPolicy: Pick<PolicyRules, 'monthlyCap'> | null,
  mandatePolicy: Pick<PolicyRules, 'monthlyCap'> | null,
  organizationCapChosen: boolean,
): { readonly cap: Money | null; readonly from: MonthlyCapFrom } {
  if (!organizationCapChosen) return { cap: null, from: 'not-set' };
  if (mandatePolicy?.monthlyCap) return { cap: mandatePolicy.monthlyCap, from: 'mandate-policy' };
  if (organizationPolicy?.monthlyCap) return { cap: organizationPolicy.monthlyCap, from: 'organization-policy' };
  return { cap: null, from: 'none' };
}

/** The organisation's setup, the agent, supplier, source and order, whatever the mandate. */
function statusChecks(input: DecisionInput, fail: Fail): void {
  // A setup gate: even a mandate's policy setting a cap doesn't stand in for the admin's choice.
  if (!input.organizationCapChosen) fail('ORG_MONTHLY_CAP_NOT_SET');
  if (input.agent.status !== 'ACTIVE') fail('AGENT_SUSPENDED');
  // Suspended is named apart (E6-P5): the admin's brake, not a supplier still to verify.
  if (input.supplierStatus === 'SUSPENDED') fail('SUPPLIER_SUSPENDED');
  else if (input.supplierStatus !== 'VERIFIED') fail('SUPPLIER_NOT_VERIFIED');
  if (!input.sourceMayFund) fail('SOURCE_NOT_USABLE');
  if (input.duplicateOrder) fail('DUPLICATE_ORDER_REFERENCE');
  if (input.possibleDuplicate) fail('POSSIBLE_DUPLICATE_ORDER');
}

/** ACTIVE, this agent's, and before its end. */
function mandateInForce(input: DecisionInput, mandate: MandateInForce): boolean {
  return (
    mandate.status === 'ACTIVE' &&
    mandate.agentId === input.agent.id &&
    (mandate.endsAt === null || input.now.getTime() < mandate.endsAt.getTime())
  );
}

/** Within the bank consent, in its currency: per payment where it sets one, per month where it sets one by the month. */
function withinConsent(consent: ConsentCeiling | null, amount: Money, monthTotal: Money): boolean {
  if (consent?.currency !== amount.currency) return false;
  return (
    (consent.maxPayment === null || !over(amount, consent.maxPayment)) &&
    (consent.maxMonth === null || !over(monthTotal, consent.maxMonth))
  );
}

/** An amount as the evidence keeps it, exact: `500000 AED`. */
const moneyText = (m: Money | null): string | null => (m === null ? null : `${String(m.minor)} ${m.currency}`);

/**
 * The consent as the evidence keeps it: its two limits, as since E9; and from
 * 5A2, a consent with no limit per payment adds its currency, which is weighed
 * (a request in another currency is past it) and which that limit's money
 * otherwise names. A decision with a limit per payment keeps E9's text.
 */
const consentText = (consent: ConsentCeiling | null): unknown[] | null => {
  if (consent === null) return null;
  const limits = [moneyText(consent.maxPayment), moneyText(consent.maxMonth)];
  return consent.maxPayment === null ? [...limits, consent.currency] : limits;
};

/** The limits, caps and thresholds, all in the mandate's currency. */
function amountChecks(
  input: DecisionInput,
  mandate: MandateInForce,
  policies: readonly PolicyRules[],
  monthlyCap: Money | null,
  fail: Fail,
): void {
  const { amount } = input.request;
  const monthTotal = plus(input.monthSpent, amount);

  // The agent's month is every mandate's (decision 4), so against the consent it is at least the source's own: the safe side.
  const pastConsent = !withinConsent(input.consent, amount, monthTotal);
  const overOwn = mandate.overLimit === 'approval' && !pastConsent ? 'REQUIRE_APPROVAL' : 'REQUIRE_NEW_MANDATE';
  const overOrder = over(amount, mandate.perOrderLimit);
  const overMonth = over(monthTotal, mandate.monthlyLimit);
  if (overOrder) fail('MANDATE_ORDER_LIMIT', overOwn);
  if (overMonth) fail('MANDATE_MONTHLY_LIMIT', overOwn);
  if ((overOrder || overMonth) && pastConsent) fail('MANDATE_LIMIT_PAST_CONSENT');
  for (const { perOrderCap } of policies) {
    if (perOrderCap !== null && over(amount, perOrderCap.cap)) fail('POLICY_ORDER_CAP', perOrderCap.over);
  }
  if (monthlyCap !== null && over(monthTotal, monthlyCap)) fail('POLICY_MONTHLY_CAP');

  // Over any of the three thresholds is over the lowest.
  const thresholds = [mandate.approvalThreshold, ...policies.flatMap((p) => p.approvalThreshold ?? [])];
  const overThreshold = (a: Money): boolean => thresholds.some((threshold) => over(a, threshold));
  if (overThreshold(amount)) fail('APPROVAL_THRESHOLD');
  // A split: this order alone is within the threshold, with the supplier's other open ones it isn't (ADR-014 §5).
  else if (mandate.splitCheck && overThreshold(plus(input.splitOpen, amount))) fail('AGGREGATE_THRESHOLD');
}

/**
 * The input as the evidence keeps it: canonical JSON of every fact weighed,
 * for the caller to hash with its key (PRD §5.2's evaluated input hash). No
 * free text, as none is weighed.
 */
export function decisionInputText(input: DecisionInput): string {
  const amount = moneyText;
  const rules = (p: PolicyRules | null): unknown[] | null =>
    p === null
      ? null
      : [
          p.versionId,
          p.perOrderCap === null ? null : [amount(p.perOrderCap.cap), p.perOrderCap.over],
          amount(p.monthlyCap),
          amount(p.approvalThreshold),
          p.supplierIds,
        ];
  const { request, mandate } = input;
  return JSON.stringify([
    [amount(request.amount), request.supplierId.toLowerCase(), request.fundingSourceId.toLowerCase()],
    input.now.toISOString(),
    [input.agent.id, input.agent.status],
    mandate === null
      ? null
      : [
          mandate.id,
          mandate.agentId,
          mandate.status,
          mandate.versionId,
          amount(mandate.perOrderLimit),
          amount(mandate.monthlyLimit),
          amount(mandate.approvalThreshold),
          mandate.supplierIds,
          mandate.fundingSourceId,
          mandate.splitCheck,
          mandate.endsAt?.toISOString() ?? null,
        ],
    input.supplierStatus,
    input.sourceMayFund,
    rules(input.organizationPolicy),
    rules(input.mandatePolicy),
    amount(input.monthSpent),
    amount(input.splitOpen),
    input.duplicateOrder,
    // The old default monthly cap's place: AED 20,000 in a decision sealed before E2 (its `defaultMonthlyCap` fact), none since.
    null,
    // From G5 (decision 11a): a decision sealed before it has no `possibleDuplicate` fact, and its text ends above.
    input.possibleDuplicate,
    // From E2: a decision sealed before it has no `organizationCapChosen` fact, and its text ends above.
    input.organizationCapChosen,
    // Last, from E9: a decision sealed before it has no `overLimit` or consent facts, and its text ends above.
    mandate?.overLimit ?? null,
    consentText(input.consent),
  ]);
}

/**
 * The facts weighed that no record keeps as they were (G3, PRD §8: every
 * decision reconstructable): when, the statuses then, and the sums. Sealed
 * with the decision, they and the versions the request names (mandate,
 * policies, supplier) give decisionInputText back, so its keyed hash can be
 * checked again.
 */
export function decisionFacts(input: DecisionInput): Readonly<Record<string, string | boolean | null>> {
  return {
    weighedAt: input.now.toISOString(),
    agentStatus: input.agent.status,
    mandateStatus: input.mandate?.status ?? null,
    supplierStatus: input.supplierStatus,
    sourceMayFund: input.sourceMayFund,
    monthSpent: `${String(input.monthSpent.minor)} ${input.monthSpent.currency}`,
    splitOpen: `${String(input.splitOpen.minor)} ${input.splitOpen.currency}`,
    duplicateOrder: input.duplicateOrder,
    possibleDuplicate: input.possibleDuplicate,
    // None since E2 (decision 15): a decision sealed before it keeps the AED 20,000 default it weighed.
    defaultMonthlyCap: null,
    organizationCapChosen: input.organizationCapChosen,
    // From E9 (decision 23): what the version chose over its limits, and the consent an approval past them may reach.
    overLimit: input.mandate?.overLimit ?? null,
    // The most one payment may be under the consent (since 5A2 the lower of its limit per payment and a period's).
    consentMaxPayment: moneyText(input.consent?.maxPayment ?? null),
    consentMaxMonth: moneyText(input.consent?.maxMonth ?? null),
    // From 5A2: the consent's currency only where it sets no limit per payment (that limit's money names it otherwise).
    ...(input.consent !== null && input.consent.maxPayment === null ? { consentCurrency: input.consent.currency } : {}),
  };
}
