CREATE TABLE IF NOT EXISTS event_log (
  event_id CHAR(36) NOT NULL,
  occurred_at DATETIME(6) NOT NULL,
  actor VARCHAR(128) NOT NULL,
  action VARCHAR(64) NOT NULL,
  object_type VARCHAR(64) NOT NULL,
  object_id VARCHAR(128) NOT NULL,
  request_id VARCHAR(128) NULL,
  trace_id VARCHAR(128) NULL,
  ip VARCHAR(45) NULL,
  ua VARCHAR(255) NULL,
  payload_json JSON NULL,
  tags JSON NULL,
  PRIMARY KEY (event_id),
  KEY ix_event_log_occurred_at (occurred_at),
  KEY ix_event_log_actor_occurred_at (actor, occurred_at),
  KEY ix_event_log_action_occurred_at (action, occurred_at),
  KEY ix_event_log_object_type_object_id_occurred_at (object_type, object_id, occurred_at),
  KEY ix_event_log_request_id (request_id),
  KEY ix_event_log_trace_id (trace_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS object_truth (
  object_type VARCHAR(64) NOT NULL,
  object_id VARCHAR(128) NOT NULL,
  updated_at DATETIME(6) NOT NULL,
  last_event_id CHAR(36) NOT NULL,
  payload_json JSON NULL,
  tags JSON NULL,
  PRIMARY KEY (object_type, object_id),
  KEY ix_object_truth_updated_at (updated_at),
  KEY ix_object_truth_last_event_id (last_event_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
