"""Settings for the public-feed scanner, read from environment variables (GitHub Actions secrets)."""
import os


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


SUPABASE_URL = _env("SUPABASE_URL").rstrip("/")
SUPABASE_SERVICE_KEY = _env("SUPABASE_SERVICE_KEY")

CRAWLER_CONTACT = "crawler@sentientlogs.com"
USER_AGENT = f"SentientLogsBot/0.2 (+https://sentientlogs.com/about; mailto:{CRAWLER_CONTACT})"
ROBOTS_AGENTS = ("SentientLogsBot", "LedgerBot")


def robots_ok(rp, url: str) -> bool:
    """Allowed only if every name we have used is allowed."""
    return all(rp.can_fetch(a, url) for a in ROBOTS_AGENTS)


# Politeness: at least 2 seconds between requests to the same site.
SECONDS_BETWEEN_REQUESTS = max(2.0, float(os.environ.get("SECONDS_BETWEEN_REQUESTS", "2")))
REQUEST_TIMEOUT = 30
