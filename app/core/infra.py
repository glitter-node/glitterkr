"""
app.core.infra Docstring
"""
from app.core.session_registry import SessionRegistry

session_registry = SessionRegistry(
    session_ttl_sec=120,
    sweep_interval_sec=15,
    max_sessions_total=2000,
    max_sessions_per_ip=50,
    max_queue_size=100,
    drop_policy="drop_oldest",
    max_message_bytes=8192,
)
