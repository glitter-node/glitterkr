CREATE TABLE IF NOT EXISTS audit_digest_5m (
  bucket_start DATETIME NOT NULL,
  event_type VARCHAR(50) NOT NULL,
  ip VARCHAR(45) NULL,
  user_id BIGINT UNSIGNED NULL,
  path VARCHAR(255) NULL,
  ip_key VARCHAR(45) NOT NULL DEFAULT '',
  user_id_key BIGINT UNSIGNED NOT NULL DEFAULT 0,
  path_key VARCHAR(255) NOT NULL DEFAULT '',
  count INT UNSIGNED NOT NULL,
  last_seen_at DATETIME NOT NULL,
  PRIMARY KEY (bucket_start, event_type, ip_key, user_id_key, path_key),
  KEY ix_audit_digest_5m_event_type_bucket_start (event_type, bucket_start),
  KEY ix_audit_digest_5m_bucket_start_event_type (bucket_start, event_type),
  KEY ix_audit_digest_5m_ip_key_bucket_start (ip_key, bucket_start),
  KEY ix_audit_digest_5m_user_id_key_bucket_start (user_id_key, bucket_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
