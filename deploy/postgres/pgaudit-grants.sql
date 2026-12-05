-- Object-audit the reads (and writes) of sensitive tables. Run as the schema owner
-- (lms_migrate) after every migration run; idempotent; tables that do not exist yet are skipped.
-- pgaudit.role = 'pgaudit_auditor' makes pgAudit log any statement touching these tables.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['user_profiles','mfa_factors','sessions','refresh_tokens','password_resets',
                           'questions','grades','grade_history','grade_change_requests','audit_logs','data_subject_requests',
                           'submissions','submission_files','quiz_attempts','messages','user_roles',
                           'mfa_recovery_codes','issued_transcripts']
  LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO pgaudit_auditor', t);
    END IF;
  END LOOP;
END $$;
