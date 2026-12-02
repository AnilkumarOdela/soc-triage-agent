"""FastAPI backend package for the SOC Alert-Triage Agent."""

from soc_agent.api.main import app, create_app

__all__ = ["app", "create_app"]
