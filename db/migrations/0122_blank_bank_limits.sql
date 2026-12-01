-- A bank's limits may be blank (Phase 5 slice 5A2): the UAE standard makes
-- each of a payment consent's controls optional (the most a payment, the
-- period, the most a period in money and in payments), so a real partner's
-- consent may set some and not others. Each is null where the bank set none;
-- Agent X never makes one up. A null limit is one Agent X doesn't check
-- against; the bank still holds whatever it set, and refuses past it before
-- any money moves.
--
-- Still sealed as before (0029): a limit changed to null past the app widens
-- the controls, and is caught at the next read like any other change. Each
-- set limit keeps its own check (above nothing; a known period). No row
-- changes: every source so far has all four.

ALTER TABLE funding_sources.sources
  ALTER COLUMN limit_period DROP NOT NULL,
  ALTER COLUMN max_payment_minor DROP NOT NULL,
  ALTER COLUMN max_period_minor DROP NOT NULL,
  ALTER COLUMN max_period_payments DROP NOT NULL;
