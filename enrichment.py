import asyncio
import aiohttp
from typing import Dict, Any
from loguru import logger

class LogEnricher:
    def __init__(self, abuse_api_key: str):
        self.api_key = abuse_api_key
        self.abuse_url = "https://abuseipdb.com"
        self.cache: Dict[str, Dict[str, Any]] = {}

    async def get_geo_ip(self, ip: str) -> Dict[str, Any]:
        """
        Placeholder for geoip2 async integration.
        Replace with async reading of MaxMind database if self-hosting.
        """
        # Simulated async MaxMind lookup
        await asyncio.sleep(0.001) 
        return {"country_iso_code": "US", "city_name": "Austin"}

    async def check_threat_intel(self, session: aiohttp.ClientSession, ip: str) -> Dict[str, Any]:
        if ip in self.cache:
            return self.cache[ip]

        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        params = {
            'ipAddress': ip,
            'maxAgeInDays': '90'
        }

        try:
            async with session.get(self.abuse_url, headers=headers, params=params, timeout=3.0) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    score = data.get('data', {}).get('abuseConfidenceScore', 0)
                    enrichment = {
                        "is_malicious": score > 25,
                        "reputation_score": score
                    }
                    self.cache[ip] = enrichment
                    return enrichment
        except Exception as e:
            logger.error(f"Threat intel lookup failed for {ip}: {e}")
        
        return {"is_malicious": False, "reputation_score": 0}

    async def enrich_event(self, session: aiohttp.ClientSession, event_dict: Dict[str, Any]) -> Dict[str, Any]:
        ip = event_dict.get("source.ip")
        if not ip:
            return event_dict

        geo_task = asyncio.create_task(self.get_geo_ip(str(ip)))
        threat_task = asyncio.create_task(self.check_threat_intel(session, str(ip)))
        
        geo, threat = await asyncio.gather(geo_task, threat_task)
        
        event_dict["geo"] = geo
        event_dict["threat"] = threat
        return event_dict
