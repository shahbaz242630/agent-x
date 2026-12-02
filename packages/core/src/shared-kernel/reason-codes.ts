/**
 * The one registry of reason codes (ADR-011 §8, SEC-EVD-06). A reason code
 * says why a request was refused, held, sent for approval or failed. It is
 * recorded with each decision and state change, and returned to API clients,
 * in error responses too.
 *
 * - Code that records a reason types it as `ReasonCode`, so an unregistered
 *   code fails the type check, and lint refuses `as ReasonCode`.
 * - Each code has a description, which is its public documentation. Error
 *   responses send it as their message, so it never names anything internal.
 * - Codes are stable: never rename or reuse one, because clients and past
 *   evidence depend on it. Add new codes in alphabetical order.
 */
export const REASON_CODES = {
  ACTIVITY_EXPORTS_BUSY:
    'Agent X is making another large download of an activity log right now, so this one was not made or logged. Try again in a minute.',
  ACTIVITY_EXPORTS_SPENT:
    'You have downloaded the activity log as many times as you may for now (5 an hour; your own activity, 20 a day), so this one was not made. Try again later.',
  ACTIVITY_EXPORT_EXPIRED:
    "The background download was kept for 7 days and has been deleted, so it can't be downloaded. Ask for it again.",
  ACTIVITY_EXPORT_NOT_READY:
    "The background download isn't ready, or couldn't be made, so its file can't be downloaded yet. Check its state: wait while it is building, or ask again if it failed.",
  ACTIVITY_EXPORT_TOO_LARGE:
    'The range holds more requests than one download may (50,000), so nothing was downloaded or logged. Ask for it as a background download, or download it in shorter ranges.',
  ACTIVITY_EXPORT_UNDER_WAY:
    "Another background download of the organisation's activity log is still being made, so this one wasn't asked for. Wait until it is ready or has failed, then ask again.",
  ACTIVITY_EXPORT_UNREADABLE:
    "Agent X couldn't read that part of the file from its store just now, so nothing was sent. Try again in a minute.",
  ADMIN_APPROVAL_ONLY:
    "The request is above its mandate's own per-order or monthly limit, so only an admin of the organisation may approve it. Ask an admin to approve it, or reject it. Nothing was changed.",
  AGENT_ADDS_SPENT:
    "The organisation has registered as many agents as it may in 24 hours, so this one wasn't registered. Try again tomorrow; if no one at the organisation registered them, tell its admins at once.",
  AGENT_BUSY:
    "The agent has several payment requests being decided at Agent X right now, so this one waited its turn too long and wasn't made. Wait the number of seconds in the Retry-After header, then send the same request again with the same Idempotency-Key.",
  AGENT_CANCELS_SPENT:
    "The agent has cancelled as many of its own spend requests as it may in 24 hours, so this one wasn't cancelled. An admin or finance approver can still cancel it; if the agent keeps cancelling, look at what it is doing.",
  AGENT_KEYS_FULL:
    'The agent already has as many working keys as it may: a rotation is still in its overlap. Wait for the older key to expire, revoke one, or rotate ending the old key at once, then try again. Nothing was changed.',
  AGENT_KEYS_SPENT:
    "The organisation has issued as many agent keys as it may in 24 hours, so this one wasn't issued. Try again tomorrow; if no one at the organisation rotated them, tell its admins at once.",
  AGENT_KEYS_TOO_MANY:
    "The agent has had 100 keys, ended ones included, the most Agent X keeps for one agent, so it can't be given another. Register it again as a new agent to give it a key. Nothing was changed.",
  AGENT_KEY_ENDED:
    "The agent key this request was made with was ended at once after it was approved, so it wasn't handed to the bank, and the money held for it was freed. The agent asks again with a live key.",
  AGENT_KEY_NOT_LIVE: 'The key is revoked or expired, so there is nothing to rotate. Nothing was changed.',
  AGENT_KEY_REVOKED: 'The key is revoked already. Nothing was changed.',
  AGENT_NOT_ACTIVE:
    'The agent is suspended, so no mandate can be drafted for it. Lift its suspension first. Nothing was changed.',
  AGENT_NOT_SUSPENDED: 'The agent is active, so there is no suspension to lift. Nothing was changed.',
  AGENT_OWNER_NOT_ELIGIBLE:
    "The member can't own an agent: they must be an active admin or developer of the organisation. Nothing was changed.",
  AGENT_OWNER_UNCHANGED: 'The member already owns the agent, so nothing was changed.',
  AGENT_SUSPENDED:
    "The agent is suspended or revoked, so it can't request payments; a suspended one can again once an admin lifts its suspension. Nothing is held for the request.",
  AGENT_ZONE_KEPT:
    'The agent’s months are already counted in another time zone, from its first request on, and a new mandate can’t move them. Draft it in the time zone its mandate shows. Nothing was changed.',
  AGGREGATE_THRESHOLD:
    "Together with the same supplier's other open or paid requests in the aggregation window, this request crosses the approval threshold, so a person must approve it.",
  ALREADY_A_MEMBER:
    "You already belong to this organisation, so its invitation can't be accepted. Ask one of its admins if your role should change.",
  APPROVAL_LAPSED:
    'The request was approved more than 7 days ago (time it was paused counts) and not yet paid, so it was cancelled before it reached the bank, and the money held for it was freed. The agent asks again with a new request if it is still needed.',
  APPROVAL_REJECTED:
    'A person at your organisation rejected this request, so it will not be paid. Its reservation was released; ask again only if what you need has changed.',
  APPROVAL_THRESHOLD:
    "The amount is above the approval threshold, the lowest of the mandate's and its policies', so a person must approve it.",
  AUDIT_EXPORTS_SPENT:
    'You have downloaded the audit log as many times as you may in an hour (5), so this one was not made. Try again later.',
  AUDIT_EXPORT_TOO_LARGE:
    'The range holds more events than one download may (10,000), so nothing was downloaded or logged. Download it in shorter ranges, or for fewer actions.',
  BAD_REQUEST: "The request is malformed, so it can't be read.",
  BANK_ACCOUNT_UNKNOWN:
    "The staging bank holds no account by this ID, so nothing was approved. List the bank's accounts and pick one of them.",
  BANK_FORM_NOT_OPEN:
    "No payee form of this organisation's is open at the staging partner under this address: it was filled in already, or it ran out. Nothing was changed. Start a new registration if one is still needed.",
  BANK_FORM_REFUSED:
    "The staging partner's payee form can't take these details: the account must be a UAE IBAN with valid check digits, and the name readable. Nothing was changed. Fix them and send the form again.",
  BANK_LINK_NOT_WAITING:
    "No link of this organisation's is waiting at the staging bank under this session: it was approved or turned down already, or it ran out. Nothing was changed. Start a new link if one is still needed.",
  CASE_REFERENCES_FULL:
    "This payment already has the most partner case references it keeps (20), so this one wasn't added. Nothing was changed. Ask the payment partner to give one reference for the case.",
  CONNECTIONS_FULL:
    'The agent already has 10 working app connections, the most it may have at once, so this one was not made. Revoke one it no longer needs, then connect the app again.',
  CONNECTIONS_SPENT:
    'The organisation has connected as many apps to its agents as it may in 24 hours (20), so this one was not made. Try again tomorrow; if no one at the organisation connected them, tell its admins at once.',
  CONNECTIONS_TOO_MANY:
    'The agent has had 100 app connections, ended ones included, the most Agent X keeps for one agent, so it can’t be given another. Register it again as a new agent to connect it. Nothing was changed.',
  CONNECTION_AGENT_NOT_ACTIVE:
    'The agent is suspended, so no app can be connected to it. Lift its suspension first, or choose another agent. Nothing was changed.',
  CONNECTION_REVOKED: 'The app connection is revoked already, so it can’t work again. Nothing was changed.',
  CONNECTION_SCOPES_REFUSED:
    'The permissions chosen are not all ones the app asked for and the agent holds, so the app was not connected. Choose among those shown, then allow it again.',
  CONSENT_PAYEES_OPEN:
    "This bank account's consent doesn't list whom the business may pay, so there is no list of suppliers to approve. Nothing was changed.",
  CONSENT_PAYEE_LIMIT:
    "The bank lets this account's consent name fewer suppliers than were chosen, so nothing was sent to the bank. Choose fewer suppliers: the bank's own limit is shown with the account's approvals.",
  CONTACTS_FULL:
    'The organisation already has as many registered contacts as it may, so no other can be added. Remove one first.',
  CONTACT_ADDS_SPENT:
    "The organisation has started adding as many registered contacts as it may in 24 hours, so this one wasn't started. Try again tomorrow; if no one at the organisation started them, tell its admins at once.",
  CONTACT_CLOSED:
    "This registered contact can't be confirmed: it was confirmed already, or it was asked for in another way. Ask for it again if it is still needed.",
  CONTACT_EXISTS: "This address is already one of the organisation's registered contacts, so it was not added again.",
  CONTACT_NOT_ACTIVE:
    "This registered contact isn't active: it was removed already, or it was never confirmed. Nothing was changed.",
  CURRENCY_NOT_ALLOWED:
    "An amount weighed is not in the mandate's currency: the request's, or a limit the organisation's policies set (AED 20,000 a month per agent is the default in AED only). Amounts are never converted, so the request is refused. Nothing was reserved.",
  DUPLICATE_ORDER_REFERENCE:
    'An earlier request for the same supplier and order reference is still open, has an unknown outcome or was paid, so this one is refused.',
  EVIDENCE_CHANGED_WHILE_READING:
    'The spend request or its payment kept changing while its evidence was read, so no evidence was given (the download is still logged). Try again in a moment.',
  EVIDENCE_EXPORTS_SPENT:
    'You have downloaded spend-request evidence as many times as you may in an hour (20), so this one was not made. Try again later.',
  EVIDENCE_TOO_LARGE:
    'This spend request has more events than one evidence download may hold (2,000), so nothing was downloaded or logged. Download the audit log instead, filtered to the request and its payment.',
  FAILURE_PROPOSAL_ALONE_LOCKED:
    "No other admin can confirm this proposal, and an admin or finance approver was removed or had their role changed in the last 14 days, so it can't be confirmed by one person alone until then. Nothing was changed.",
  FAILURE_PROPOSAL_CONFIRMER_TOO_NEW:
    "You've been a member of this organisation for less than 14 days, so you can't be the second admin to confirm a payment marked failed or paid yet. Nothing was changed. Ask another admin.",
  FAILURE_PROPOSAL_GRANTED_BY_PROPOSER:
    "Your admin role was given or approved by the admin who proposed marking this payment failed or paid, so you can't be their second person. Nothing was changed. Ask another admin; if no other admin can, the proposer can confirm it themselves a day after proposing.",
  FAILURE_PROPOSAL_OPEN:
    "An admin has already proposed marking this payment failed or paid, and it waits for a second admin to confirm it, so another proposal isn't made. Nothing was changed. Confirm or withdraw the one open.",
  FAILURE_PROPOSAL_TOO_RECENT:
    "You proposed marking this payment failed or paid less than 24 hours ago. With one admin only in the organisation, you can confirm your own proposal a day after making it, so it isn't confirmed yet. Nothing was changed.",
  FAILURE_PROPOSAL_YOURS:
    'You proposed marking this payment failed or paid, so a second admin of the organisation must confirm it, not you. Nothing was changed. Ask another admin to check with your bank and confirm it.',
  FORBIDDEN:
    "You're signed in, or an agent with its key, but this address answers other roles or callers only, so the request is refused.",
  HEADERS_TOO_LARGE:
    "The request's headers are larger than accepted, so it is refused. Large cookies are the usual cause.",
  HISTORY_TOO_LONG:
    "The organisation's records behind this decision are longer than Agent X reads at once, so it wasn't decided. Nothing was changed. Contact Agent X support.",
  HISTORY_UNCHECKED:
    "The integrity hold can only be cleared once Agent X has checked the organisation's whole history of spend requests, which it does in the background once the investigation is recorded. It hasn't finished yet, so nothing was changed. Try again in a few minutes.",
  HOLD_CHANGED:
    'The integrity hold was cleared by someone else while this clearing was being made, so nothing was changed. Look at the hold again.',
  IDEMPOTENCY_KEY_BUSY:
    'An earlier request with this Idempotency-Key is still being done. Wait the number of seconds in the Retry-After header, then send the same request again with the same key.',
  IDEMPOTENCY_KEY_INVALID:
    'This address changes something, so each request must carry an Idempotency-Key header: 1 to 255 visible ASCII characters, no spaces, new for each change you mean to make. Send the same key again only to retry the same request.',
  IDEMPOTENCY_KEY_REUSED:
    'This Idempotency-Key was already used for a different request, so this one is refused and nothing was changed. Use a new key for a new change.',
  INSUFFICIENT_SCOPE:
    "The agent's key doesn't hold every scope this address needs, so the request is refused. The WWW-Authenticate header names them: ask the organisation for a key that holds them.",
  INTEGRITY_FAILED:
    "Some of the organisation's records couldn't be verified, so this answer is withheld and the organisation is on hold while it is looked into. The Agent X team has been alerted.",
  INTERNAL_ERROR:
    'Something went wrong on our side, so the request failed. Quote the correlation ID if you contact support.',
  INVITATION_CLOSED:
    "This invitation can't be confirmed: it was confirmed already, or it has ended. Ask for a new invitation if one is still needed.",
  INVITATION_INVALID:
    "This invitation can't be accepted by you: its link isn't one we know, or you signed in with another email address. Sign in with the address you were invited at, or ask the organisation's admin for a new invitation.",
  LINK_STARTS_SPENT:
    "The organisation has started as many bank account links as it may in 24 hours, so this one wasn't started. Try again tomorrow; if no one at the organisation started them, tell its admins at once.",
  MANDATE_DRAFTS_SPENT:
    "The organisation has drafted as many mandate versions as it may in 24 hours, so this one wasn't drafted. Try again tomorrow; if no one at the organisation drafted them, tell its admins at once.",
  MANDATE_DRAFT_EXPIRED:
    "The draft's end date has passed, so it can't be accepted. Draft a new version with a later end. Nothing was changed.",
  MANDATE_ENDED:
    'The mandate is revoked or expired, or its end date has passed, so it can no longer change. Draft a new mandate for the agent instead. Nothing was changed.',
  MANDATE_LIMIT_PAST_CONSENT:
    "The request is above the mandate's own limit and above what its funding source's bank consent allows, per payment or per month, so the bank would refuse it. It is refused: it needs a smaller request, or the bank consent raised when it is renewed.",
  MANDATE_MONTHLY_LIMIT:
    "With what the agent has already spent or holds this month, this request is above the mandate's monthly limit. If the mandate chose to send such requests for approval and it is within the bank consent, it waits for an admin's approval; otherwise it is refused, and it needs a new mandate version with a higher limit, or capacity freeing up.",
  MANDATE_NOT_ACCEPTED:
    "The mandate has no version in force yet: its draft's own choice applies once it is accepted. Accept it, or draft a new version with another choice. Nothing was changed.",
  MANDATE_NOT_ACTIVE: 'The mandate is not in force (ACTIVE), so there is nothing to suspend. Nothing was changed.',
  MANDATE_NOT_IN_FORCE:
    'The agent has no mandate in force for this request: none was accepted yet, it is suspended, revoked or expired, its end date has passed, or a newer version replaced the one it was decided under. So the request is refused. Nothing is held for the request.',
  MANDATE_NOT_SUSPENDED: 'The mandate is not suspended, so there is no suspension to lift. Nothing was changed.',
  MANDATE_NOT_WAITING:
    'The version named is not the draft waiting for acceptance: none waits, or a newer draft replaced it. Look at the mandate again and accept the draft it shows. Nothing was changed.',
  MANDATE_OPEN:
    'The agent already has a mandate waiting for acceptance or in force. Draft a new version of that mandate instead. Nothing was changed.',
  MANDATE_ORDER_LIMIT:
    "The amount is above the mandate's per-order limit. If the mandate chose to send such requests for approval and it is within the bank consent, it waits for an admin's approval; otherwise it is refused, and only a new mandate version with a higher limit could allow it.",
  MANDATE_PAST_CONSENT:
    "A limit is above what the funding source's bank consent allows, or the mandate's currency is not the source's, and the mandate is strict about its consent. Lower the limit, or make the mandate flexible. Nothing was changed.",
  MANDATE_SUSPENDED:
    'The mandate is suspended, so no new version can be accepted until it is resumed. Nothing was changed.',
  MEMBER_DEACTIVATED:
    "This member was deactivated, so their role can't be changed and they can't be deactivated again. Invite them again to bring them back.",
  MEMBER_ELSEWHERE:
    "This member also belongs to another organisation, and their login signs in to each of them, so one organisation can't reset their second factor. Contact Agent X support, who follow the runbook.",
  METHOD_NOT_ALLOWED:
    'Streamable HTTP only: the MCP endpoint takes POST alone, as the Allow header says. Set your client’s transport to streamable-http; there is no SSE stream and no session.',
  NOT_FOUND: 'There is nothing at this address, or the feature is not available.',
  NOT_ON_HOLD:
    "The organisation isn't on its integrity hold, so there is no hold to investigate or clear. Nothing was changed.",
  NO_COUNTING_CONTACTS:
    'The organisation has no registered contact that counts yet (a contact counts 7 days after it is added), so no one can confirm a reset of a second factor. Add a contact, or wait until one counts.',
  NO_FAILURE_PROPOSAL:
    'No proposal of this kind to mark this payment failed or paid is open, so there is nothing to confirm or withdraw. Nothing was changed. An admin proposes it first.',
  NO_INVESTIGATION:
    'The integrity hold can only be cleared after its investigation is recorded, and there is no investigation by this ID of the hold as it now stands. Record the investigation first.',
  ORGANISATION_BUSY:
    "The organisation has a lot of work in progress at Agent X right now, so this request waited too long. Wait the number of seconds in the Retry-After header, then send the same request again, with the same Idempotency-Key if it has one: it won't be done twice.",
  ORGANIZATION_INVALID:
    'This address acts in one organisation, so the request must name it in an AgentX-Organization header, by its ID. This one named none, or not an ID, so it is refused.',
  ORG_FROZEN:
    'The organisation is frozen: while it is, no request is decided or approved, and a freeze chosen to cancel ends those pending. A refusal is temporary: the same idempotency key can be used again once the freeze is lifted.',
  ORG_MONTHLY_CAP_NOT_SET:
    "The organisation's admin hasn't yet set its monthly cap per agent (an amount, or none beyond each mandate's own monthly limit), so no agent may spend. An admin sets it in the organisation's policy; until then every request is refused. Nothing was reserved.",
  ORG_NOT_FROZEN: 'The organisation is not frozen, so there is nothing to unfreeze. Nothing was changed.',
  ORIGIN_REFUSED:
    "A browser request that changes something must come from Agent X's own web address, and this one didn't, so it is refused.",
  OWN_MEMBERSHIP:
    "An admin can't change their own role or deactivate themselves, so the organisation always keeps an admin. Ask another admin to make the change.",
  OWN_RESET:
    "No one can ask to reset their own second factor: another admin must ask for it. If you're the organisation's only admin, contact Agent X support, who follow the runbook.",
  PARTNER_EVENT_MALFORMED:
    "The partner's message was signed, but its body isn't a message this address reads, so nothing was taken in.",
  PARTNER_EVENT_REFUSED:
    "The partner's message didn't carry a signature that holds, so it was refused and nothing was taken in.",
  PARTNER_REF_MISMATCH:
    "The payment already holds the payment partner's own reference for it, and the one given (or the open proposal's) is another, so it isn't marked paid by that one. Nothing was changed. Check the reference with your bank: it is the one shown on the payment; withdraw a proposal naming another.",
  PARTNER_UNAVAILABLE:
    "The payment partner didn't answer, or none is set up here, so nothing was done at the partner. Try again in a few minutes.",
  PASSKEY_REFUSED:
    "The login service didn't accept the new passkey, so it was not added and nothing else changed. Start adding the passkey again in Agent X.",
  PASSKEY_REQUIRED:
    'Your role here is admin or finance approver, which needs a passkey, and this session was signed in without one, so the request is refused. Sign out, then sign in again with your passkey (a security key, or Windows Hello).',
  PASSKEY_TICKET_ALREADY_ISSUED:
    "The page's one-time link for adding the passkey was already given out for this request, and can't be shown again. Start adding the passkey again.",
  PASSKEY_TICKET_INVALID:
    'This link for adding a passkey has run out, or was used already, so nothing was changed. Go back to Agent X and start adding the passkey again.',
  PAYEE_CHANGE_NOT_YOURS:
    'Only the admin who registered these bank details can confirm them, so nothing was changed. Ask them to confirm it, or withdraw the change and register the details again.',
  PAYEE_NEEDS_BANK_APPROVAL:
    "The business's bank hasn't yet approved paying this supplier from this account, so once the request is approved it waits: it isn't sent to the bank, and its money stays held. It goes by itself once the business approves this supplier at its bank. If that doesn't happen within 7 days of the request's approval, it is voided and its money freed. Don't ask to pay the same order again while it waits.",
  PAYEE_REGISTRATIONS_SPENT:
    "The organisation has registered as many suppliers' bank details as it may in 24 hours, so this one wasn't started. Try again tomorrow; if no one at the organisation started them, tell its admins at once.",
  PAYEE_ROUTE_NOT_OFFERED:
    "The payment partner doesn't take a supplier's bank details this way, so nothing was started. Use the other way it offers.",
  PAYLOAD_TOO_LARGE: 'The request body is larger than this address accepts, so it is refused.',
  PAYMENT_NOT_UNKNOWN:
    "The payment isn't waiting for a final answer from the bank (its outcome is known, or it is still under way), so it can't be marked failed or paid. Nothing was changed. Look at the payment in your audit log.",
  PAYMENT_TOO_RECENT:
    "The payment was handed to the bank less than 24 hours ago, and the bank may still settle it, so it can't be marked failed or paid yet. Nothing was changed. Try again once a day has passed since its hand-off.",
  PENDING_CHOICE_NOT_OFFERED:
    'This is the mandate’s first version, so no requests are pending under it and there is nothing to cancel or carry over: leave the choice out. Nothing was changed.',
  PENDING_CHOICE_REQUIRED:
    'A version is in force, so choose what happens to its pending requests: cancel them, or carry them over to the new version, each checked again under its terms. Nothing was changed.',
  PENDING_REQUESTS_CANCELLED:
    "It is already suspended or frozen with its pending requests cancelled, or its bank consent ran out with them set to be cancelled, which can't be undone, so they can't be paused, kept or held now. Nothing was changed.",
  PENDING_REQUESTS_TOO_MANY:
    'No longer returned: a move now cancels what it can at once and the rest within minutes (kept so the list of codes stays stable).',
  PENDING_REQUESTS_TOO_MANY_TO_CARRY:
    'More requests are pending under the version in force than can be checked again at once (20), so nothing was changed. Choose cancel, or approve, reject or cancel some first, then try again.',
  PLATFORM_BUSY:
    "Agent X as a whole has as much work in progress as it can take right now, so this request waited too long. Wait the number of seconds in the Retry-After header, then send the same request again, with the same Idempotency-Key if it has one: it won't be done twice.",
  POLICY_CHANGES_SPENT:
    "The organisation has changed its policies as many times as it may in 24 hours, so this change wasn't made. Try again tomorrow; if no one at the organisation made these changes, tell its admins at once.",
  POLICY_CURRENCY_REFUSED:
    "The policy's currency isn't one Agent X takes here (AED in the Pilot), or a mandate's policy isn't in its mandate's currency. Nothing was changed.",
  POLICY_MONTHLY_CAP:
    "With what the agent has already spent or holds this month, this request is above the agent's monthly cap set by the organisation's policies, so it is refused. Nothing was reserved.",
  POLICY_ORDER_CAP:
    "The amount is above a per-order cap the organisation's policies set, so it is refused or sent for approval, as that policy says.",
  POLICY_SUPPLIER_NOT_ALLOWED:
    "The organisation's policies don't allow payments to this supplier, so the request is refused. Nothing was reserved.",
  POLICY_SUPPLIER_UNKNOWN:
    "A supplier the policy names is not one of the organisation's. Check the suppliers' IDs. Nothing was changed.",
  POLICY_WIDER_THAN_MANDATE:
    "A mandate's policy may only narrow it, and a rule here goes past the mandate's terms: a cap or threshold above the mandate's own, or a supplier the mandate doesn't name. Nothing was changed.",
  POSSIBLE_DUPLICATE_ORDER:
    'An earlier request to the same supplier that is still open, has an unknown outcome or was paid has an order reference the bank would carry the same way (as INV_22 and INV-22, or the same number in other digits), so this may be the same order: a person must approve it.',
  RATE_LIMITED:
    'Too many requests came from this client address, or from this signed-in person, in the last minute. Wait the number of seconds in the Retry-After header, then try again.',
  RECHECK_NOT_OFFERED:
    'Nothing the spend request was decided on has changed in a way that asks for a re-check, so approve it as it is: leave `recheck` out. Nothing was changed.',
  RECHECK_REQUIRED:
    'The supplier’s details changed after the spend request was decided and have been verified again, so it isn’t approved under the old ones: ask again with `recheck`, to see how it is weighed under the new details before you approve. Nothing was changed.',
  RENEWAL_ALREADY_OPEN:
    "A new list of suppliers for this bank account is already waiting at the bank, so another wasn't started. Finish or turn down that one at the bank, check it in Agent X, then try again.",
  RENEWAL_CHANGED:
    "The suppliers' bank details or the bank account's approval changed while the list was being sent to the bank, so nothing was started. Look at the list again and start again.",
  RENEWAL_NOT_OFFERED:
    "Your bank partner can't re-approve this account's suppliers through Agent X yet, so nothing was sent to the bank. Nothing was changed; payments to suppliers the current approval names still go.",
  RENEWAL_REFUSED_BY_PARTNER:
    "The payment partner refused to start the bank's approval of this list of suppliers, so nothing was sent to the bank and nothing was changed. Check the suppliers' bank details, then try again; if it repeats, contact support.",
  RENEWAL_SUPPLIER_NOT_PAYABLE:
    "One of the suppliers chosen isn't one of the organisation's verified suppliers with bank details registered, so the list wasn't sent to the bank. Nothing was changed. Verify the supplier, or leave it out.",
  REQUEST_CHANGED:
    "Something the spend request was decided on has changed since (its mandate, the supplier, the funding source, the agent or the key it asked with), or it would no longer be allowed, so it can't be approved as it is. If the supplier's new details are waiting to be verified under a pause, it can be approved, re-checked, once they are; otherwise reject it, and the agent asks again. Nothing was changed.",
  REQUEST_EXPIRED:
    'The spend request waited for approval as long as its organisation allows (24, 48 or 72 hours, as chosen when it was asked), so it has expired and can no longer be approved: its reservation and order claim were released. The agent must ask again.',
  REQUEST_NOT_CANCELLABLE:
    'The spend request has ended (denied or expired) or was handed off for payment already, so it can no longer be cancelled. Nothing was changed.',
  REQUEST_NOT_WAITING:
    'The spend request is no longer waiting for approval: it was approved, rejected, cancelled or expired already, so it can no longer be approved or rejected. Nothing was changed.',
  REQUEST_TIMEOUT: 'The request took too long to arrive, so it is refused. Send it again.',
  REQUEST_VOIDED:
    'Something this request was decided under stopped before it was paid (the reasons after this one say what), so it will not be paid. Its reservation was released. Ask again once what they name is in force, or at once if a new version replaced it.',
  RESET_ASKS_SPENT:
    "The organisation's admins have asked for as many resets as they may in 24 hours, so this one wasn't asked for. Try again tomorrow; if no one at the organisation asked for them, tell its admins at once.",
  RESET_CLOSED:
    "This reset can't be confirmed or cancelled any more: it was confirmed already, cancelled, completed, or it lapsed. Nothing was changed. Look at the organisation's resets again.",
  RESET_OPEN:
    "This member already has a reset of their second factor under way, so another isn't asked for. Look at the organisation's resets, and cancel that one first if it is wrong.",
  ROLE_UNCHANGED: 'The member already has this role, so nothing was changed.',
  SECOND_FACTOR_REMOVED:
    "A second factor of yours was removed in the last 7 days (by a reset or at the login service), or a security key or passkey added beside one you had, so for 7 days from then you keep only what a developer or a viewer may do, in every organisation. If you didn't make this change, tell your organisation's admins at once.",
  SIGN_IN_FAILED: "The sign-in couldn't be completed, so no session was opened. Start again from the sign-in page.",
  SIGN_IN_UNAVAILABLE:
    "The sign-in service couldn't be reached just now, so no session was opened. Wait the number of seconds in the Retry-After header, then start again from the sign-in page.",
  SOLO_PATH_LOCKED:
    "No one else can verify this supplier yet, and an admin or finance approver was removed or had their role changed in the last 14 days, so it can't be verified by one person alone until then. Nothing was changed.",
  SOURCE_NOT_MANDATED:
    "The funding source named is not the mandate's, so the request is refused. Use the mandate's funding source. Nothing was reserved.",
  SOURCE_NOT_SUSPENDED:
    'The bank account is active, or ended for good, so there is no suspension to lift. Nothing was changed. An ended one needs a new link.',
  SOURCE_NOT_USABLE:
    "The funding source can't fund payments now (it is suspended, unavailable or ended, or its bank consent has expired), or an admin cancelled the requests waiting on it, by suspending it or by reactivating it with a fresh start. No mandate or request can draw on it while it can't fund payments, and nothing is held for a request on it.",
  STATEMENT_CHANGED:
    "The words this change is confirmed with aren't the ones Agent X confirms it with now (they changed, or none were named), so this request changed nothing. Read them again (GET /v1/statements) and confirm with the version shown. A retry sent after a release changed the words is refused this way even if its first try went through: check what was done before trying again.",
  STEP_UPS_SPENT:
    "You've confirmed as many changes by signing in again as one person may in 24 hours (200), so this one wasn't confirmed. Try again later; if you didn't make all of them, tell your admins at once.",
  STEP_UP_FAILED:
    "Signing in again couldn't confirm this change, so it wasn't confirmed. Start the change again, then sign in again as the same person, with your second factor: your passkey, if you're an admin or a finance approver.",
  SUPPLIER_ADDS_SPENT:
    "The organisation has added as many suppliers as it may in 24 hours, so this one wasn't added. Try again tomorrow; if no one at the organisation added them, tell its admins at once.",
  SUPPLIER_CALL_NOTE_NEEDED:
    "The bank's name check didn't fully match the supplier's name, so a written note of the call-back is needed: who you spoke to and what they confirmed. Nothing was changed.",
  SUPPLIER_CHANGED:
    "The supplier's payment details changed after the request was decided, so it is refused before hand-off.",
  SUPPLIER_CHANGES_SPENT:
    "The organisation has changed its suppliers' details as many times as it may in 24 hours, so this change wasn't made. Try again tomorrow; if no one at the organisation made these changes, tell its admins at once.",
  SUPPLIER_CHANGE_WAITING:
    "A change of this supplier's bank details is already waiting to be confirmed, so another isn't made. Confirm or withdraw that one first.",
  SUPPLIER_COOLING_OFF:
    "The supplier's bank details are still in their 24-hour cooling-off, so it can't be verified yet. Nothing was changed. Look at the supplier for when it ends.",
  SUPPLIER_DETAILS_UNCHANGED:
    "These are the supplier's details already, so nothing was changed, and it stays as verified as it was.",
  SUPPLIER_NAME_MISMATCH:
    "The bank says the account holder's name doesn't match the supplier's, so it can't be verified. Nothing was changed. Call the supplier on its known number, then withdraw or replace the bank details.",
  SUPPLIER_NOT_ALLOWED:
    "The mandate doesn't allow payments to this supplier, so the request is refused. Nothing was reserved.",
  SUPPLIER_NOT_SUSPENDED: 'The supplier is not suspended, so there is no suspension to lift. Nothing was changed.',
  SUPPLIER_NOT_UNVERIFIED:
    'The supplier is verified or suspended, so there is nothing to verify. Nothing was changed. Look at the supplier again.',
  SUPPLIER_NOT_VERIFIED:
    "The supplier is not one of the organisation's verified suppliers: it is unknown or not yet verified, or an admin cancelled the requests waiting on it by reactivating it with a fresh start. So the request is refused. Nothing is held for the request.",
  SUPPLIER_NO_CHANGE_WAITING:
    "No change of this supplier's bank details is waiting, so there is nothing to confirm or withdraw. Nothing was changed. Look at the supplier again.",
  SUPPLIER_NO_PAYEE:
    'The supplier has no bank details registered yet, so there is nothing to verify. Nothing was changed. Register its bank details first.',
  SUPPLIER_PAYEE_TAKEN:
    "Another of the organisation's suppliers is already paid to this bank account, suspended ones included, so it isn't this supplier's too. Nothing was changed. Look at the organisation's suppliers.",
  SUPPLIER_PHONE_TOO_NEW:
    "The supplier's phone number changed less than 30 days ago, so a call-back to it can't verify the supplier yet. Nothing was changed.",
  SUPPLIER_REMITTANCE_UNCHANGED:
    "This is already the supplier's remittance email setting, so nothing was changed and no sign-in is needed.",
  SUPPLIER_SUSPENDED:
    "The organisation has suspended this supplier, so the request is refused. Nothing is held for the request. The agent asks again once an admin lifts the supplier's suspension.",
  SUPPLIER_UNKNOWN:
    "A supplier the mandate names is not one of the organisation's. Check the suppliers' IDs. Nothing was changed.",
  TOO_MANY_CONTACTS:
    "The organisation has more registered contact records than Agent X checks at once, so its contacts can't be read or changed. Contact Agent X support.",
  TOO_MANY_RESETS:
    "The organisation has more reset records than Agent X checks at once, so this reset can't be asked for. Contact Agent X support.",
  TRADE_LICENCE_UNCHANGED:
    "This is the organisation's trade licence number already, so nothing was changed and no sign-in is needed.",
  UNAUTHENTICATED:
    'This address answers only a signed-in person or an agent with its key, and the request came from neither, so it is refused.',
  UNSUPPORTED_MEDIA_TYPE: "The request body's content type isn't accepted at this address, so it is refused.",
  VERIFIER_ENTERED_DETAILS:
    "You entered some of this supplier's details, so a second person must verify them. Nothing was changed.",
  VERIFIER_GRANTED_BY_ENTERER:
    "Your role was given or approved by a person who entered this supplier's details, so you can't be their second person. Nothing was changed. Ask another admin or finance approver.",
  VERIFIER_TOO_NEW:
    "You've been a member of this organisation for less than 14 days, so you can't verify a supplier yet. Nothing was changed.",
  WAITING_CHOICE_NOT_OFFERED:
    'These rules would reject no request waiting for approval, so there is nothing to reject or leave: leave `waitingRequests` out. Nothing was changed.',
  WAITING_CHOICE_REQUIRED:
    'These rules would reject requests waiting for approval (the preview lists them), so choose what happens to them: reject them now, or leave them for their approvers. Nothing was changed.',
  WAITING_REQUESTS_TOO_MANY_TO_REJECT:
    'No longer returned: a change now rejects 20 at once and the rest within minutes (kept so the list of codes stays stable).',
} as const satisfies Readonly<Record<string, string>>;

export type ReasonCode = keyof typeof REASON_CODES;

/**
 * True only for a registered code. Use it on a code read back from the
 * database or another outside source, where the compiler can't vouch for it
 * and `as ReasonCode` is refused by lint. Inherited names such as `toString`
 * are not codes.
 */
export function isReasonCode(value: string): value is ReasonCode {
  return Object.hasOwn(REASON_CODES, value);
}
