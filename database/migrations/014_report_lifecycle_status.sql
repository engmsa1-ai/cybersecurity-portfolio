-- Align the persisted report lifecycle with the Rust API contract.
-- "rejected" is written by the review endpoint but was missing from the
-- original assessment_reports status CHECK constraint.
BEGIN;

ALTER TABLE assessment_reports
  DROP CONSTRAINT IF EXISTS assessment_reports_status_check;

ALTER TABLE assessment_reports
  ADD CONSTRAINT assessment_reports_status_check
  CHECK (status IN ('draft', 'in_review', 'approved', 'rejected', 'published', 'withdrawn'));

COMMIT;
