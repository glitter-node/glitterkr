CREATE TABLE IF NOT EXISTS audit_log (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  event_type VARCHAR(50) NOT NULL,
  user_id BIGINT UNSIGNED NULL,
  ip VARCHAR(45) NULL,
  ua VARCHAR(255) NULL,
  path VARCHAR(255) NULL,
  method VARCHAR(10) NULL,
  status_code INT NULL,
  detail JSON NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY ix_audit_log_event_type_created_at (event_type, created_at),
  KEY ix_audit_log_user_id_created_at (user_id, created_at),
  KEY ix_audit_log_ip_created_at (ip, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
