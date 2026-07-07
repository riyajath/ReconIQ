"""
Indicator type detection.

Determines whether a user-supplied string is an IP address, domain,
email address, or username based on regex matching.

Detection order:
  1. IPv4 / IPv6 regex  → IndicatorType.IP
  2. Contains '@'        → IndicatorType.EMAIL
  3. Domain regex        → IndicatorType.DOMAIN
  4. Fallback            → IndicatorType.USERNAME
"""

import re
from enum import Enum


class IndicatorType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    EMAIL = "email"
    USERNAME = "username"


# --- compiled patterns -------------------------------------------------------

IPV4_PATTERN = re.compile(
    r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$"
)

# Matches full and compressed IPv6 (e.g. 2001:db8::1, ::1, fe80::1%eth0)
IPV6_PATTERN = re.compile(
    r"^("
    r"([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|"            # full form
    r"([0-9a-fA-F]{1,4}:){1,7}:|"                           # trailing ::
    r"([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|"          # ::x
    r"([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|"   # ::x:x
    r"([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|"
    r"([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|"
    r"([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|"
    r"[0-9a-fA-F]{1,4}:(:[0-9a-fA-F]{1,4}){1,6}|"
    r":(:[0-9a-fA-F]{1,4}){1,7}|"                           # ::x:x:x...
    r"::)$"                                                   # bare ::
)

DOMAIN_PATTERN = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)


def detect_indicator_type(indicator: str) -> IndicatorType:
    """Return the detected :class:`IndicatorType` for *indicator*."""
    indicator = indicator.strip()

    if IPV4_PATTERN.match(indicator) or IPV6_PATTERN.match(indicator):
        return IndicatorType.IP

    if "@" in indicator:
        return IndicatorType.EMAIL

    if DOMAIN_PATTERN.match(indicator):
        return IndicatorType.DOMAIN

    return IndicatorType.USERNAME
