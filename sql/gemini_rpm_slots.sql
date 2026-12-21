-- Gemini RPM reservation table and atomic reservation function.
-- Uses Neon PostgreSQL. No additional table; only gemini_rpm_slots.

CREATE TABLE IF NOT EXISTS gemini_rpm_slots (
  reservation_id UUID PRIMARY KEY,
  provider       TEXT NOT NULL,
  quota_scope    TEXT NOT NULL,
  model          TEXT NOT NULL,
  rpm            INTEGER NOT NULL,
  slot_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  instance_id    TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  request_hash   TEXT
);

CREATE INDEX IF NOT EXISTS idx_gemini_rpm_scope_time
  ON gemini_rpm_slots (quota_scope, slot_time);

CREATE OR REPLACE FUNCTION reserve_gemini_rpm_slot(
  p_reservation_id UUID,
  p_provider TEXT,
  p_quota_scope TEXT,
  p_model TEXT,
  p_rpm INTEGER,
  p_instance_id TEXT,
  p_request_hash TEXT
) RETURNS TABLE (reservation_id UUID, was_existing BOOLEAN, accepted BOOLEAN)
LANGUAGE plpgsql VOLATILE AS $$
DECLARE
  v_now TIMESTAMPTZ;
  v_count INTEGER;
  v_existing RECORD;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended(p_quota_scope, 0));
  v_now := clock_timestamp();

  SELECT * INTO v_existing FROM gemini_rpm_slots
   WHERE gemini_rpm_slots.reservation_id = p_reservation_id;
  IF FOUND THEN
    IF v_existing.quota_scope = p_quota_scope
       AND v_existing.request_hash = p_request_hash
       AND v_existing.slot_time > v_now - INTERVAL '60 seconds' THEN
      RETURN QUERY SELECT v_existing.reservation_id, TRUE, TRUE;
      RETURN;
    ELSE
      RETURN QUERY SELECT v_existing.reservation_id, TRUE, FALSE;
      RETURN;
    END IF;
  END IF;

  SELECT COUNT(*)::int INTO v_count FROM gemini_rpm_slots
   WHERE quota_scope = p_quota_scope AND slot_time > v_now - INTERVAL '60 seconds';

  IF v_count >= p_rpm THEN
    RETURN QUERY SELECT NULL::uuid, FALSE, FALSE;
    RETURN;
  END IF;

  INSERT INTO gemini_rpm_slots (reservation_id, provider, quota_scope, model, rpm, slot_time, instance_id, request_hash)
  VALUES (p_reservation_id, p_provider, p_quota_scope, p_model, p_rpm, v_now, p_instance_id, p_request_hash);

  RETURN QUERY SELECT p_reservation_id, FALSE, TRUE;
END;
$$;
