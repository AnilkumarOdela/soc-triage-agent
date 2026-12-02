"""SOC enrichment tools (related events, IP reputation, MITRE ATT&CK lookup)."""

from soc_agent.tools.attack_lookup import AttackLookupResult, lookup_attack_technique
from soc_agent.tools.ip_reputation import IPReputationResult, check_ip_reputation
from soc_agent.tools.related_events import (
    RelatedEventsResult,
    RelatedEventSummary,
    init_events_db,
    query_related_events,
    upsert_alert_events,
)

__all__ = [
    "AttackLookupResult",
    "IPReputationResult",
    "RelatedEventSummary",
    "RelatedEventsResult",
    "check_ip_reputation",
    "init_events_db",
    "lookup_attack_technique",
    "query_related_events",
    "upsert_alert_events",
]
