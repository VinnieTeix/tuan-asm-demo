"""
DNS Resolution and Domain Classification Module
Performs DNS lookups and classifies domain status
"""

import asyncio
import dns.resolver
import dns.asyncresolver
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class DomainStatus(Enum):
    ACTIVE = "active"           # Resolves and responds to HTTP
    ORPHANED = "orphaned"       # DNS record exists, but no active service
    MISCONFIGURED = "misconfigured"  # Resolves but responds with errors
    UNRESOLVABLE = "unresolvable"    # No DNS record found
    UNKNOWN = "unknown"


@dataclass
class DNSResult:
    """DNS resolution result for a domain"""
    domain: str
    status: DomainStatus
    a_records: List[str] = None
    aaaa_records: List[str] = None
    cname_records: List[str] = None
    mx_records: List[str] = None
    txt_records: List[str] = None
    ns_records: List[str] = None
    has_dns: bool = False
    error: Optional[str] = None
    
    def __post_init__(self):
        self.a_records = self.a_records or []
        self.aaaa_records = self.aaaa_records or []
        self.cname_records = self.cname_records or []
        self.mx_records = self.mx_records or []
        self.txt_records = self.txt_records or []
        self.ns_records = self.ns_records or []


class DNSResolver:
    """Async DNS resolver for domain classification"""
    
    def __init__(
        self,
        timeout: float = 5.0,
        nameservers: List[str] = None,
        max_concurrent: int = 20
    ):
        self.timeout = timeout
        self.nameservers = nameservers or ['8.8.8.8', '1.1.1.1', '9.9.9.9']
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._resolver = None
    
    def _get_resolver(self) -> dns.asyncresolver.Resolver:
        """Get or create async DNS resolver"""
        if self._resolver is None:
            self._resolver = dns.asyncresolver.Resolver()
            self._resolver.nameservers = self.nameservers
            self._resolver.lifetime = self.timeout
        return self._resolver
    
    async def resolve_domain(self, domain: str) -> DNSResult:
        """Resolve a single domain and gather all DNS records"""
        async with self._semaphore:
            result = DNSResult(domain=domain, status=DomainStatus.UNKNOWN)
            
            resolver = self._get_resolver()
            
            # Record types to query
            record_types = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS']
            
            for record_type in record_types:
                try:
                    answers = await resolver.resolve(domain, record_type)
                    records = [str(rdata) for rdata in answers]
                    
                    if record_type == 'A':
                        result.a_records = records
                        result.has_dns = True
                    elif record_type == 'AAAA':
                        result.aaaa_records = records
                        result.has_dns = True
                    elif record_type == 'CNAME':
                        result.cname_records = records
                        result.has_dns = True
                    elif record_type == 'MX':
                        result.mx_records = records
                        result.has_dns = True
                    elif record_type == 'TXT':
                        result.txt_records = records
                        result.has_dns = True
                    elif record_type == 'NS':
                        result.ns_records = records
                        result.has_dns = True
                        
                except dns.resolver.NXDOMAIN:
                    # Domain doesn't exist
                    continue
                except dns.resolver.NoAnswer:
                    # No records of this type
                    continue
                except dns.resolver.NoNameservers:
                    result.error = "No nameservers available"
                    continue
                except dns.exception.Timeout:
                    result.error = "DNS timeout"
                    continue
                except Exception as e:
                    logger.debug(f"DNS error for {domain} ({record_type}): {e}")
                    continue
            
            # Determine initial status based on DNS results
            if not result.has_dns:
                result.status = DomainStatus.UNRESOLVABLE
            else:
                # Has DNS but status will be updated after HTTP check
                result.status = DomainStatus.UNKNOWN
            
            return result
    
    async def resolve_domains(self, domains: List[str]) -> Dict[str, DNSResult]:
        """Resolve multiple domains concurrently"""
        tasks = [self.resolve_domain(domain) for domain in domains]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        domain_results = {}
        for domain, result in zip(domains, results):
            if isinstance(result, Exception):
                logger.error(f"DNS resolution failed for {domain}: {result}")
                domain_results[domain] = DNSResult(
                    domain=domain,
                    status=DomainStatus.UNKNOWN,
                    error=str(result)
                )
            else:
                domain_results[domain] = result
        
        return domain_results
    
    def get_ips(self, result: DNSResult) -> List[str]:
        """Extract all IP addresses from DNS result"""
        ips = []
        ips.extend(result.a_records)
        ips.extend(result.aaaa_records)
        return ips
    
    def analyze_dns_records(self, result: DNSResult) -> Dict[str, any]:
        """Analyze DNS records for interesting patterns"""
        analysis = {
            "has_mail": len(result.mx_records) > 0,
            "cloud_indicators": [],
            "cdn_indicators": [],
            "interesting_txt": []
        }
        
        # Check for cloud provider patterns in CNAME/A records
        cloud_patterns = {
            "aws": ["amazonaws.com", "aws.", "elb.", "cloudfront."],
            "azure": ["azure.", "azurewebsites.", "blob.core.windows.net", "cloudapp.azure."],
            "gcp": ["googleapis.", "google.", "appspot.", "cloudfunctions."],
            "cloudflare": ["cloudflare.", "cdn.cloudflare."],
            "heroku": ["heroku.", "herokuapp."],
            "vercel": ["vercel.", "now.sh"],
            "netlify": ["netlify."]
        }
        
        all_records = result.cname_records + result.a_records
        record_str = " ".join(all_records).lower()
        
        for provider, patterns in cloud_patterns.items():
            for pattern in patterns:
                if pattern in record_str:
                    analysis["cloud_indicators"].append(provider)
                    break
        
        # Check TXT records for interesting data
        for txt in result.txt_records:
            txt_lower = txt.lower()
            if any(x in txt_lower for x in ["spf", "dkim", "dmarc", "google-site", "ms=", "docusign"]):
                analysis["interesting_txt"].append(txt)
        
        return analysis

