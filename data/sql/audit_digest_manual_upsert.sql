SET @start_time = '2026-01-01 00:00:00';
SET @end_time = '2026-01-01 02:00:00';

INSERT INTO audit_digest_5m (
  bucket_start,
  event_type,
  ip,
  user_id,
  path,
  ip_key,
  user_id_key,
  path_key,
  count,
  last_seen_at
)
SELECT
  FROM_UNIXTIME(FLOOR(UNIX_TIMESTAMP(created_at) / 300) * 300) AS bucket_start,
  event_type,
  ip,
  user_id,
  path,
  COALESCE(ip, '') AS ip_key,
  COALESCE(user_id, 0) AS user_id_key,
  COALESCE(path, '') AS path_key,
  COUNT(*) AS count,
  MAX(created_at) AS last_seen_at
FROM audit_log
WHERE created_at >= @start_time AND created_at < @end_time
GROUP BY
  bucket_start,
  event_type,
  ip_key,
  user_id_key,
  path_key,
  ip,
  user_id,
  path
ON DUPLICATE KEY UPDATE
  count = VALUES(count),
  last_seen_at = GREATEST(last_seen_at, VALUES(last_seen_at)),
  ip = VALUES(ip),
  user_id = VALUES(user_id),
  path = VALUES(path);
