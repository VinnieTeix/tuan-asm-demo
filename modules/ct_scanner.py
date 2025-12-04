"""
Certificate Transparency Log Scanner
Queries crt.sh for certificates associated with domains
"""

import asyncio
import aiohttp
from typing import List, Dict, Set, Optional
from dataclasses import dataclass, field
import re
import logging

logger = logging.getLogger(__name__)


@dataclass
class CTResult:
    """Result from Certificate Transparency search"""
    domain: str
    issuer: str
    not_before: str
    not_after: str
    is_wildcard: bool = False
    source: str = "crt.sh"


class CTScanner:
    """Scans Certificate Transparency logs via crt.sh API"""
    
    CRT_SH_URL = "https://crt.sh/"
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout)
        )
        return self
    
    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()
    
    async def search_domain(self, domain: str) -> List[CTResult]:
        """Search CT logs for a specific domain"""
        results = []
        
        try:
            url = f"{self.CRT_SH_URL}?q=%.{domain}&output=json"
            async with self._session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    results = self._parse_ct_response(data, domain)
                else:
                    logger.warning(f"CT search failed for {domain}: HTTP {response.status}")
        except asyncio.TimeoutError:
            logger.warning(f"CT search timeout for {domain}")
        except Exception as e:
            logger.error(f"CT search error for {domain}: {e}")
        
        return results
    
    async def search_company_name(self, company_name: str) -> List[CTResult]:
        """Search CT logs for company name in certificate CN/SAN"""
        results = []
        
        # Clean company name for search
        search_term = company_name.lower().replace(" ", "%")
        
        try:
            url = f"{self.CRT_SH_URL}?q={search_term}&output=json"
            async with self._session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    results = self._parse_ct_response(data, company_name)
                else:
                    logger.warning(f"CT search failed for {company_name}: HTTP {response.status}")
        except asyncio.TimeoutError:
            logger.warning(f"CT search timeout for {company_name}")
        except Exception as e:
            logger.error(f"CT search error for {company_name}: {e}")
        
        return results
    
    def _parse_ct_response(self, data: List[Dict], source_query: str) -> List[CTResult]:
        """Parse crt.sh JSON response into CTResult objects"""
        results = []
        seen_domains = set()
        
        if not data:
            return results
        
        for entry in data:
            name_value = entry.get("name_value", "")
            common_name = entry.get("common_name", "")
            issuer = entry.get("issuer_name", "Unknown")
            not_before = entry.get("not_before", "")
            not_after = entry.get("not_after", "")
            
            # Extract all domains from name_value (can contain multiple)
            domains = set()
            for line in name_value.split("\n"):
                domain = line.strip().lower()
                if domain and self._is_valid_domain(domain):
                    domains.add(domain)
            
            if common_name and self._is_valid_domain(common_name):
                domains.add(common_name.lower())
            
            for domain in domains:
                if domain not in seen_domains:
                    seen_domains.add(domain)
                    results.append(CTResult(
                        domain=domain,
                        issuer=issuer,
                        not_before=not_before,
                        not_after=not_after,
                        is_wildcard=domain.startswith("*.")
                    ))
        
        return results
    
    def _is_valid_domain(self, domain: str) -> bool:
        """Check if string looks like a valid domain"""
        # Basic domain validation
        if not domain or len(domain) < 3:
            return False
        
        # Allow wildcards
        if domain.startswith("*."):
            domain = domain[2:]
        
        # Must contain at least one dot
        if "." not in domain:
            return False
        
        # Basic character validation
        pattern = r'^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$'
        return bool(re.match(pattern, domain.lower()))
    
    async def scan_all(
        self,
        company_name: str,
        primary_domain: str,
        secondary_domains: List[str] = None
    ) -> Dict[str, List[CTResult]]:
        """
        Perform comprehensive CT scan for all inputs
        Returns dict with results grouped by search query
        """
        secondary_domains = secondary_domains or []
        
        results = {
            "company_name": [],
            "primary_domain": [],
            "secondary_domains": []
        }
        
        # Create search tasks
        tasks = []
        
        # Search by company name
        tasks.append(("company_name", self.search_company_name(company_name)))
        
        # Search primary domain
        tasks.append(("primary_domain", self.search_domain(primary_domain)))
        
        # Search secondary domains
        for domain in secondary_domains:
            tasks.append(("secondary_domains", self.search_domain(domain)))
        
        # Execute all searches concurrently
        for source, task in tasks:
            try:
                task_results = await task
                results[source].extend(task_results)
            except Exception as e:
                logger.error(f"Error in CT scan for {source}: {e}")
        
        return results
    
    def extract_unique_domains(self, results: Dict[str, List[CTResult]]) -> Set[str]:
        """Extract unique domain names from all CT results"""
        unique_domains = set()
        
        for source, ct_results in results.items():
            for result in ct_results:
                domain = result.domain
                
                # Convert wildcard to base domain
                if domain.startswith("*."):
                    domain = domain[2:]
                
                unique_domains.add(domain)
        
        return unique_domains

