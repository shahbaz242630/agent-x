-- A payee the receiving bank says is blocked (Phase 5 slice 5B; plan F8): the
-- UAE standard's name check answers a blocked account with a 403 (v2.1) or a
-- blocked `AccountStatus` (v2.2), and a partner passes it on. A registration
-- refused for it fails with its own reason, `account_blocked`, so the console
-- can say so plainly rather than "the details were wrong". The reason sits
-- beside the three before it (0033); no row changes.

ALTER TABLE suppliers.beneficiary_registrations
  DROP CONSTRAINT beneficiary_registrations_failure_check,
  ADD CONSTRAINT beneficiary_registrations_failure_check
    CHECK (failure IN ('invalid_details', 'account_blocked', 'expired', 'unknown'));
