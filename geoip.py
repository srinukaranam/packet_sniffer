"""
geoip.py — Phase 5: IP Geolocation
Maps IP addresses to country, city, and ASN (ISP/org name).
Uses ip-api.com (free, no API key needed) for online lookup,
and falls back to a local cache to avoid repeat lookups.
"""

import json
import os
import socket
import urllib.request
import urllib.error
from typing import Optional
from dataclasses import dataclass, field

CACHE_FILE = "geoip_cache.json"

# Private/reserved IP ranges — no point looking these up
PRIVATE_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "127.", "0.", "169.254.", "224.", "240.", "255.",
)


@dataclass
class GeoResult:
    ip:          str
    country:     str = "Unknown"
    country_code:str = "??"
    city:        str = "Unknown"
    region:      str = "Unknown"
    org:         str = "Unknown"      # ISP / ASN
    lat:         float = 0.0
    lon:         float = 0.0
    is_private:  bool = False


class GeoIPLookup:
    """
    Lightweight GeoIP resolver.
    Caches results to disk so each IP is only looked up once.
    Works without any paid API key.
    """

    def __init__(self):
        self._cache: dict = self._load_cache()

    def _load_cache(self) -> dict:
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r") as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_cache(self):
        try:
            with open(CACHE_FILE, "w") as f:
                json.dump(self._cache, f, indent=2)
        except Exception:
            pass

    def is_private(self, ip: str) -> bool:
        return any(ip.startswith(p) for p in PRIVATE_PREFIXES)

    def lookup(self, ip: str) -> GeoResult:
        """Look up an IP address. Returns cached result if available."""
        if not ip or ip == "0.0.0.0":
            return GeoResult(ip=ip or "0.0.0.0", is_private=True)

        # Return private range immediately
        if self.is_private(ip):
            return GeoResult(ip=ip, country="Private", country_code="--",
                             city="Local", org="Private Network", is_private=True)

        # Return cached result
        if ip in self._cache:
            d = self._cache[ip]
            return GeoResult(**d)

        # Online lookup via ip-api.com (free tier: 45 requests/min)
        try:
            url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,org,lat,lon"
            req = urllib.request.urlopen(url, timeout=3)
            data = json.loads(req.read().decode())

            if data.get("status") == "success":
                result = GeoResult(
                    ip           = ip,
                    country      = data.get("country", "Unknown"),
                    country_code = data.get("countryCode", "??"),
                    city         = data.get("city", "Unknown"),
                    region       = data.get("regionName", "Unknown"),
                    org          = data.get("org", "Unknown"),
                    lat          = data.get("lat", 0.0),
                    lon          = data.get("lon", 0.0),
                    is_private   = False,
                )
                # Cache the result
                self._cache[ip] = result.__dict__
                self._save_cache()
                return result
        except Exception:
            pass

        # Offline fallback
        return GeoResult(ip=ip, country="Offline", country_code="??",
                         city="Unknown", org="Unknown")

    def lookup_many(self, ips: list) -> dict:
        """Look up multiple IPs. Returns dict of ip -> GeoResult."""
        return {ip: self.lookup(ip) for ip in set(ips) if ip}

    def flag(self, country_code: str) -> str:
        """Convert country code to emoji flag (e.g. IN -> India flag)."""
        if not country_code or len(country_code) != 2 or country_code in ("--", "??"):
            return ""
        try:
            return chr(0x1F1E6 + ord(country_code[0]) - ord('A')) + \
                   chr(0x1F1E6 + ord(country_code[1]) - ord('A'))
        except Exception:
            return ""


# Global singleton — import and use directly
geo = GeoIPLookup()
