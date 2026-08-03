-- Applicability and structured reason fields required by the assessment contract.
ALTER TABLE control_assessments
  ADD COLUMN IF NOT EXISTS reason_code text;

ALTER TABLE review_decisions
  ADD COLUMN IF NOT EXISTS final_applicability text;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_name = 'review_decisions'
               AND column_name = 'final_applicability') THEN
    ALTER TABLE review_decisions
      DROP CONSTRAINT IF EXISTS review_decisions_final_applicability_check;
    ALTER TABLE review_decisions
      ADD CONSTRAINT review_decisions_final_applicability_check
      CHECK (final_applicability IS NULL OR final_applicability IN
             ('APPLICABLE', 'NOT_APPLICABLE', 'OUT_OF_SCOPE', 'UNDECIDED'));
  END IF;
END
$$;
