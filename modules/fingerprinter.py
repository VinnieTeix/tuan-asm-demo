"""
Website Fingerprinting Module
Performs HTTP probing and similarity matching for corporate asset identification
"""

import asyncio
import aiohttp
import hashlib
import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
import logging

logger = logging.getLogger(__name__)


@dataclass
class WebFingerprint:
    """Fingerprint data for a website"""
    domain: str
    url: str
    status_code: int = 0
    title: Optional[str] = None
    favicon_hash: Optional[str] = None
    server_header: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)
    is_reachable: bool = False
    is_https: bool = False
    redirect_chain: List[str] = field(default_factory=list)
    error: Optional[str] = None
    response_time_ms: float = 0


@dataclass
class SimilarityResult:
    """Result of comparing two websites"""
    domain: str
    reference_domain: str
    title_similarity: float = 0.0
    favicon_match: bool = False
    header_similarity: float = 0.0
    technology_overlap: float = 0.0
    overall_score: float = 0.0
    is_probable_corporate: bool = False


class Fingerprinter:
    """Website fingerprinting and similarity analysis"""
    
    COMMON_FAVICON_PATHS = [
        '/favicon.ico',
        '/favicon.png',
        '/apple-touch-icon.png',
        '/static/favicon.ico'
    ]
    
    def __init__(
        self,
        timeout: int = 10,
        max_concurrent: int = 15,
        follow_redirects: bool = True
    ):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.follow_redirects = follow_redirects
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        connector = aiohttp.TCPConnector(limit=self.max_concurrent, ssl=False)
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            connector=connector,
            headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        )
        return self
    
    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()
    
    async def fingerprint_domain(self, domain: str) -> WebFingerprint:
        """Generate fingerprint for a domain"""
        async with self._semaphore:
            fingerprint = WebFingerprint(domain=domain, url=f"https://{domain}")
            
            # Try HTTPS first, then HTTP
            for protocol in ['https', 'http']:
                url = f"{protocol}://{domain}"
                fingerprint.url = url
                
                try:
                    import time
                    start_time = time.time()
                    
                    async with self._session.get(
                        url,
                        allow_redirects=self.follow_redirects,
                        ssl=False
                    ) as response:
                        fingerprint.response_time_ms = (time.time() - start_time) * 1000
                        fingerprint.status_code = response.status
                        fingerprint.is_reachable = True
                        fingerprint.is_https = protocol == 'https'
                        
                        # Capture headers
                        fingerprint.headers = dict(response.headers)
                        fingerprint.server_header = response.headers.get('Server')
                        
                        # Track redirects
                        if response.history:
                            fingerprint.redirect_chain = [str(h.url) for h in response.history]
                        
                        # Parse HTML for title
                        if response.status == 200:
                            try:
                                content = await response.text()
                                fingerprint.title = self._extract_title(content)
                                fingerprint.technologies = self._detect_technologies(content, fingerprint.headers)
                            except Exception as e:
                                logger.debug(f"Error parsing content for {domain}: {e}")
                        
                        # Try to get favicon
                        favicon_hash = await self._get_favicon_hash(domain, protocol)
                        if favicon_hash:
                            fingerprint.favicon_hash = favicon_hash
                        
                        break  # Success, no need to try HTTP
                        
                except asyncio.TimeoutError:
                    fingerprint.error = f"Timeout ({protocol})"
                except aiohttp.ClientConnectorError as e:
                    fingerprint.error = f"Connection error: {str(e)[:50]}"
                except aiohttp.ClientSSLError as e:
                    if protocol == 'https':
                        continue  # Try HTTP
                    fingerprint.error = f"SSL error: {str(e)[:50]}"
                except Exception as e:
                    fingerprint.error = f"Error: {str(e)[:50]}"
                    logger.debug(f"Fingerprint error for {domain}: {e}")
            
            return fingerprint
    
    async def _get_favicon_hash(self, domain: str, protocol: str) -> Optional[str]:
        """Fetch and hash the favicon"""
        for path in self.COMMON_FAVICON_PATHS:
            url = f"{protocol}://{domain}{path}"
            try:
                async with self._session.get(url, ssl=False) as response:
                    if response.status == 200:
                        content = await response.read()
                        if len(content) > 0:
                            # Use MD5 hash of favicon content
                            return hashlib.md5(content).hexdigest()
            except Exception:
                continue
        return None
    
    def _extract_title(self, html: str) -> Optional[str]:
        """Extract title from HTML content"""
        try:
            match = re.search(r'<title[^>]*>([^<]+)</title>', html, re.IGNORECASE)
            if match:
                title = match.group(1).strip()
                # Clean up whitespace
                title = re.sub(r'\s+', ' ', title)
                return title[:200]  # Limit length
        except Exception:
            pass
        return None
    
    def _detect_technologies(self, html: str, headers: Dict[str, str]) -> List[str]:
        """Detect technologies from HTML and headers"""
        technologies = []
        
        # Header-based detection
        header_patterns = {
            'X-Powered-By': {'php': 'PHP', 'asp.net': 'ASP.NET', 'express': 'Express.js'},
            'Server': {'nginx': 'Nginx', 'apache': 'Apache', 'cloudflare': 'Cloudflare', 'iis': 'IIS'},
            'X-Generator': {'wordpress': 'WordPress', 'drupal': 'Drupal', 'joomla': 'Joomla'}
        }
        
        for header, patterns in header_patterns.items():
            value = headers.get(header, '').lower()
            for pattern, tech in patterns.items():
                if pattern in value:
                    technologies.append(tech)
        
        # HTML-based detection
        html_lower = html.lower()
        html_patterns = {
            'wp-content': 'WordPress',
            'react': 'React',
            'angular': 'Angular',
            'vue.js': 'Vue.js',
            'jquery': 'jQuery',
            'bootstrap': 'Bootstrap',
            'tailwind': 'Tailwind CSS',
            'shopify': 'Shopify',
            'wix.com': 'Wix',
            'squarespace': 'Squarespace',
            'hubspot': 'HubSpot',
            'salesforce': 'Salesforce'
        }
        
        for pattern, tech in html_patterns.items():
            if pattern in html_lower and tech not in technologies:
                technologies.append(tech)
        
        return technologies
    
    async def fingerprint_domains(self, domains: List[str]) -> Dict[str, WebFingerprint]:
        """Fingerprint multiple domains concurrently"""
        tasks = [self.fingerprint_domain(domain) for domain in domains]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        domain_fingerprints = {}
        for domain, result in zip(domains, results):
            if isinstance(result, Exception):
                logger.error(f"Fingerprint failed for {domain}: {result}")
                domain_fingerprints[domain] = WebFingerprint(
                    domain=domain,
                    url=f"https://{domain}",
                    error=str(result)
                )
            else:
                domain_fingerprints[domain] = result
        
        return domain_fingerprints
    
    def calculate_similarity(
        self,
        target: WebFingerprint,
        reference: WebFingerprint
    ) -> SimilarityResult:
        """Calculate similarity between target and reference website"""
        result = SimilarityResult(
            domain=target.domain,
            reference_domain=reference.domain
        )
        
        # Title similarity (simple word overlap)
        if target.title and reference.title:
            target_words = set(target.title.lower().split())
            ref_words = set(reference.title.lower().split())
            if target_words and ref_words:
                intersection = len(target_words & ref_words)
                union = len(target_words | ref_words)
                result.title_similarity = intersection / union if union > 0 else 0
        
        # Favicon match
        if target.favicon_hash and reference.favicon_hash:
            result.favicon_match = target.favicon_hash == reference.favicon_hash
        
        # Header similarity (check for matching patterns)
        if target.server_header and reference.server_header:
            if target.server_header.lower() == reference.server_header.lower():
                result.header_similarity = 1.0
            elif any(x in target.server_header.lower() for x in reference.server_header.lower().split()):
                result.header_similarity = 0.5
        
        # Technology overlap
        if target.technologies and reference.technologies:
            target_tech = set(target.technologies)
            ref_tech = set(reference.technologies)
            if ref_tech:
                overlap = len(target_tech & ref_tech)
                result.technology_overlap = overlap / len(ref_tech)
        
        # Calculate overall score (weighted average)
        weights = {
            'title': 0.3,
            'favicon': 0.35,
            'header': 0.15,
            'technology': 0.2
        }
        
        result.overall_score = (
            weights['title'] * result.title_similarity +
            weights['favicon'] * (1.0 if result.favicon_match else 0.0) +
            weights['header'] * result.header_similarity +
            weights['technology'] * result.technology_overlap
        )
        
        # Determine if probable corporate asset
        result.is_probable_corporate = result.overall_score > 0.5
        
        return result
    
    def classify_domain_status(
        self,
        fingerprint: WebFingerprint,
        has_dns: bool
    ) -> str:
        """
        Classify domain status based on fingerprint and DNS
        Returns: 'active', 'orphaned', 'misconfigured', or 'unknown'
        """
        if not has_dns:
            return 'unresolvable'
        
        if not fingerprint.is_reachable:
            return 'orphaned'
        
        if fingerprint.status_code >= 200 and fingerprint.status_code < 400:
            return 'active'
        elif fingerprint.status_code >= 400 and fingerprint.status_code < 500:
            return 'misconfigured'
        elif fingerprint.status_code >= 500:
            return 'misconfigured'
        
        return 'unknown'

