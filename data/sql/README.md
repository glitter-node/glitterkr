# SQL Updates

Apply audit trail schema update:

```bash
mysql -u <user> -p <database_name> < data/sql/20260217_audit_log.sql
```

Apply audit digest schema update:

```bash
mysql -u <user> -p <database_name> < data/sql/20260217_audit_digest_5m.sql
```

Apply audit block candidates schema update:

```bash
mysql -u <user> -p <database_name> < data/sql/20260217_audit_block_candidates.sql
```

Apply audit block candidates priority update:

```bash
mysql -u <user> -p <database_name> < data/sql/20260218_audit_block_candidates_priority.sql
```

Apply eventing schema update:

```bash
mysql -u <user> -p <database_name> < data/sql/20260221_eventing.sql
```

Run digest batch:

```bash
python -m app.scripts.audit_digest --hours 2
```

Run digest batch with candidates:

```bash
python -m app.scripts.audit_digest --hours 2 --candidates true --threshold 30 --expire-hours 24
```

Run digest rebuild:

```bash
python -m app.scripts.audit_digest --rebuild-hours 24 --chunk-hours 2
```

Run digest and anomaly check:

```bash
python -m app.scripts.audit_digest --hours 2 --show-anomalies
```

Example cron entry:

```bash
*/5 * * * * cd /volume1/glitter/glitterkr && /volume1/glitter/glitterkr/venv/bin/python -m app.scripts.audit_digest --hours 2
```
