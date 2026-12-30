ALTER TABLE audit_block_candidates
  ADD COLUMN priority TINYINT NOT NULL DEFAULT 0 AFTER score;

CREATE INDEX ix_abc_status_priority_last_seen
  ON audit_block_candidates (status, priority, last_seen_at);
