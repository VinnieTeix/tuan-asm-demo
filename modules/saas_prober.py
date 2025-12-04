"""
Shadow SaaS Workspace Detection Module
Probes popular SaaS platforms for existing workspaces tied to a domain
"""

import asyncio
import aiohttp
import json
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from enum import Enum
import logging
import re

logger = logging.getLogger(__name__)


class SaaSStatus(Enum):
    WORKSPACE_FOUND = "workspace_found"
    NO_WORKSPACE = "no_workspace"
    UNKNOWN = "unknown"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"


@dataclass
class SaaSProbeResult:
    """Result of probing a SaaS service"""
    service: str
    domain: str
    status: SaaSStatus
    workspace_name: Optional[str] = None
    details: Optional[str] = None
    confidence: float = 0.0  # 0.0 to 1.0
    risk_level: str = "low"  # low, medium, high


class SaaSProber:
    """
    Probes popular SaaS platforms for existing workspaces
    Uses public endpoints that don't require authentication
    """
    
    SAAS_SERVICES = {
        'slack': {
            'name': 'Slack',
            'check_method': '_check_slack',
            'risk': 'high'
        },
        'notion': {
            'name': 'Notion',
            'check_method': '_check_notion',
            'risk': 'medium'
        },
        'github': {
            'name': 'GitHub',
            'check_method': '_check_github',
            'risk': 'high'
        },
        'atlassian': {
            'name': 'Atlassian (Jira/Confluence)',
            'check_method': '_check_atlassian',
            'risk': 'high'
        },
        'trello': {
            'name': 'Trello',
            'check_method': '_check_trello',
            'risk': 'medium'
        },
        'asana': {
            'name': 'Asana',
            'check_method': '_check_asana',
            'risk': 'medium'
        },
        'monday': {
            'name': 'Monday.com',
            'check_method': '_check_monday',
            'risk': 'medium'
        },
        'miro': {
            'name': 'Miro',
            'check_method': '_check_miro',
            'risk': 'low'
        },
        'figma': {
            'name': 'Figma',
            'check_method': '_check_figma',
            'risk': 'medium'
        },
        'airtable': {
            'name': 'Airtable',
            'check_method': '_check_airtable',
            'risk': 'medium'
        },
        'linear': {
            'name': 'Linear',
            'check_method': '_check_linear',
            'risk': 'medium'
        },
        'hubspot': {
            'name': 'HubSpot',
            'check_method': '_check_hubspot',
            'risk': 'high'
        }
    }
    
    def __init__(self, timeout: int = 15, max_concurrent: int = 5):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'application/json, text/html, */*',
                'Accept-Language': 'en-US,en;q=0.9'
            }
        )
        return self
    
    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()
    
    async def probe_all_services(self, domain: str) -> List[SaaSProbeResult]:
        """Probe all configured SaaS services for a domain"""
        results = []
        
        tasks = []
        for service_key, service_info in self.SAAS_SERVICES.items():
            tasks.append(self._probe_service(service_key, service_info, domain))
        
        probe_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in probe_results:
            if isinstance(result, Exception):
                logger.error(f"SaaS probe error: {result}")
            elif result:
                results.append(result)
        
        return results
    
    async def _probe_service(
        self, 
        service_key: str, 
        service_info: Dict, 
        domain: str
    ) -> Optional[SaaSProbeResult]:
        """Probe a single SaaS service"""
        async with self._semaphore:
            check_method = getattr(self, service_info['check_method'], None)
            if check_method:
                try:
                    result = await check_method(domain)
                    if result:
                        result.risk_level = service_info['risk']
                    return result
                except Exception as e:
                    logger.debug(f"Error probing {service_key} for {domain}: {e}")
                    return SaaSProbeResult(
                        service=service_info['name'],
                        domain=domain,
                        status=SaaSStatus.ERROR,
                        details=str(e)[:100]
                    )
            return None
    
    async def _check_slack(self, domain: str) -> SaaSProbeResult:
        """Check if domain has a Slack workspace using email check endpoint"""
        result = SaaSProbeResult(
            service='Slack',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Check if domain has Slack workspace via team lookup
            # This is a public endpoint for checking workspace existence
            test_email = f"info@{domain}"
            url = "https://slack.com/api/auth.findTeam"
            
            async with self._session.post(
                url,
                data={'email': test_email},
                headers={'Content-Type': 'application/x-www-form-urlencoded'}
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    if data.get('ok') and data.get('team_id'):
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.workspace_name = data.get('team', {}).get('name')
                        result.confidence = 0.9
                        result.details = f"Team ID: {data.get('team_id')}"
                    else:
                        result.status = SaaSStatus.NO_WORKSPACE
                        result.confidence = 0.7
                elif response.status == 429:
                    result.status = SaaSStatus.RATE_LIMITED
                    
        except Exception as e:
            logger.debug(f"Slack check error for {domain}: {e}")
            result.status = SaaSStatus.ERROR
            result.details = str(e)[:50]
        
        return result
    
    async def _check_notion(self, domain: str) -> SaaSProbeResult:
        """Check if domain uses Notion via SAML/SSO discovery"""
        result = SaaSProbeResult(
            service='Notion',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Check Notion's SSO configuration endpoint
            url = f"https://www.notion.so/api/v3/getSamlConfig"
            
            async with self._session.post(
                url,
                json={"email": f"test@{domain}"},
                headers={'Content-Type': 'application/json'}
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    # If SAML config exists, workspace likely exists
                    if data and data.get('samlEnabled'):
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.confidence = 0.85
                        result.details = "SSO/SAML configured"
                    else:
                        result.status = SaaSStatus.UNKNOWN
                        result.confidence = 0.3
                        
        except Exception as e:
            logger.debug(f"Notion check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_github(self, domain: str) -> SaaSProbeResult:
        """Check GitHub for organizations potentially tied to domain"""
        result = SaaSProbeResult(
            service='GitHub',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Extract potential org name from domain
            domain_parts = domain.split('.')
            potential_org = domain_parts[0]
            
            # Check if org exists via public API
            url = f"https://api.github.com/orgs/{potential_org}"
            
            async with self._session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    result.status = SaaSStatus.WORKSPACE_FOUND
                    result.workspace_name = data.get('name') or potential_org
                    result.confidence = 0.75
                    result.details = f"Public repos: {data.get('public_repos', 0)}"
                elif response.status == 404:
                    result.status = SaaSStatus.NO_WORKSPACE
                    result.confidence = 0.5  # Lower confidence - org might have different name
                elif response.status == 403:
                    result.status = SaaSStatus.RATE_LIMITED
                    
        except Exception as e:
            logger.debug(f"GitHub check error for {domain}: {e}")
            result.status = SaaSStatus.ERROR
        
        return result
    
    async def _check_atlassian(self, domain: str) -> SaaSProbeResult:
        """Check for Atlassian (Jira/Confluence) workspace"""
        result = SaaSProbeResult(
            service='Atlassian (Jira/Confluence)',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Check Atlassian's tenant discovery
            domain_parts = domain.split('.')
            potential_tenant = domain_parts[0].replace('-', '')
            
            # Try common Atlassian URL patterns
            urls_to_check = [
                f"https://{potential_tenant}.atlassian.net",
                f"https://{potential_tenant}.jira.com"
            ]
            
            for url in urls_to_check:
                try:
                    async with self._session.head(url, allow_redirects=False) as response:
                        if response.status in [200, 302, 401, 403]:
                            result.status = SaaSStatus.WORKSPACE_FOUND
                            result.workspace_name = potential_tenant
                            result.confidence = 0.7
                            result.details = f"Found at {url}"
                            return result
                except Exception:
                    continue
            
            result.status = SaaSStatus.NO_WORKSPACE
            result.confidence = 0.5
            
        except Exception as e:
            logger.debug(f"Atlassian check error for {domain}: {e}")
            result.status = SaaSStatus.ERROR
        
        return result
    
    async def _check_trello(self, domain: str) -> SaaSProbeResult:
        """Check for Trello workspace via API"""
        result = SaaSProbeResult(
            service='Trello',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            domain_parts = domain.split('.')
            potential_org = domain_parts[0]
            
            # Check organization via public lookup
            url = f"https://trello.com/{potential_org}"
            
            async with self._session.head(url, allow_redirects=True) as response:
                if response.status == 200:
                    result.status = SaaSStatus.WORKSPACE_FOUND
                    result.workspace_name = potential_org
                    result.confidence = 0.6
                else:
                    result.status = SaaSStatus.NO_WORKSPACE
                    result.confidence = 0.4
                    
        except Exception as e:
            logger.debug(f"Trello check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_asana(self, domain: str) -> SaaSProbeResult:
        """Check for Asana workspace"""
        result = SaaSProbeResult(
            service='Asana',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Asana uses email-based workspace lookup
            url = "https://app.asana.com/-/login"
            
            async with self._session.get(url) as response:
                # Just check if domain format matches Asana patterns
                # Real detection would need email validation endpoint
                result.status = SaaSStatus.UNKNOWN
                result.confidence = 0.2
                result.details = "Requires deeper probing"
                
        except Exception as e:
            logger.debug(f"Asana check error for {domain}: {e}")
        
        return result
    
    async def _check_monday(self, domain: str) -> SaaSProbeResult:
        """Check for Monday.com workspace"""
        result = SaaSProbeResult(
            service='Monday.com',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            domain_parts = domain.split('.')
            potential_slug = domain_parts[0]
            
            url = f"https://{potential_slug}.monday.com"
            
            async with self._session.head(url, allow_redirects=False) as response:
                if response.status in [200, 302]:
                    result.status = SaaSStatus.WORKSPACE_FOUND
                    result.workspace_name = potential_slug
                    result.confidence = 0.65
                else:
                    result.status = SaaSStatus.NO_WORKSPACE
                    result.confidence = 0.5
                    
        except Exception as e:
            logger.debug(f"Monday check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_miro(self, domain: str) -> SaaSProbeResult:
        """Check for Miro workspace"""
        result = SaaSProbeResult(
            service='Miro',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Miro SSO discovery
            url = f"https://miro.com/api/v1/sso-saml/discover?email=test@{domain}"
            
            async with self._session.get(url) as response:
                if response.status == 200:
                    data = await response.json()
                    if data.get('ssoEnabled'):
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.confidence = 0.8
                        result.details = "SSO enabled"
                    else:
                        result.status = SaaSStatus.UNKNOWN
                        result.confidence = 0.3
                        
        except Exception as e:
            logger.debug(f"Miro check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_figma(self, domain: str) -> SaaSProbeResult:
        """Check for Figma organization"""
        result = SaaSProbeResult(
            service='Figma',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            domain_parts = domain.split('.')
            potential_org = domain_parts[0]
            
            url = f"https://www.figma.com/@{potential_org}"
            
            async with self._session.get(url, allow_redirects=True) as response:
                if response.status == 200:
                    text = await response.text()
                    if "This profile doesn't exist" not in text:
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.workspace_name = potential_org
                        result.confidence = 0.6
                    else:
                        result.status = SaaSStatus.NO_WORKSPACE
                        result.confidence = 0.5
                        
        except Exception as e:
            logger.debug(f"Figma check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_airtable(self, domain: str) -> SaaSProbeResult:
        """Check for Airtable workspace"""
        result = SaaSProbeResult(
            service='Airtable',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Airtable uses email-based discovery
            url = "https://airtable.com/auth/signInWithSso"
            
            async with self._session.post(
                url,
                json={"email": f"test@{domain}"},
                headers={'Content-Type': 'application/json'}
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    if data.get('ssoEnabled'):
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.confidence = 0.8
                        result.details = "SSO configured"
                else:
                    result.status = SaaSStatus.UNKNOWN
                    result.confidence = 0.2
                    
        except Exception as e:
            logger.debug(f"Airtable check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_linear(self, domain: str) -> SaaSProbeResult:
        """Check for Linear workspace"""
        result = SaaSProbeResult(
            service='Linear',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            domain_parts = domain.split('.')
            potential_slug = domain_parts[0]
            
            url = f"https://linear.app/{potential_slug}"
            
            async with self._session.head(url, allow_redirects=True) as response:
                final_url = str(response.url)
                if response.status == 200 and potential_slug in final_url:
                    result.status = SaaSStatus.WORKSPACE_FOUND
                    result.workspace_name = potential_slug
                    result.confidence = 0.55
                else:
                    result.status = SaaSStatus.NO_WORKSPACE
                    result.confidence = 0.4
                    
        except Exception as e:
            logger.debug(f"Linear check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    async def _check_hubspot(self, domain: str) -> SaaSProbeResult:
        """Check for HubSpot account"""
        result = SaaSProbeResult(
            service='HubSpot',
            domain=domain,
            status=SaaSStatus.UNKNOWN
        )
        
        try:
            # Check HubSpot tracking code presence on main domain
            url = f"https://{domain}"
            
            async with self._session.get(url, ssl=False) as response:
                if response.status == 200:
                    text = await response.text()
                    if 'hs-script-loader' in text or 'hubspot' in text.lower():
                        result.status = SaaSStatus.WORKSPACE_FOUND
                        result.confidence = 0.7
                        result.details = "HubSpot tracking detected"
                    else:
                        result.status = SaaSStatus.NO_WORKSPACE
                        result.confidence = 0.3
                        
        except Exception as e:
            logger.debug(f"HubSpot check error for {domain}: {e}")
            result.status = SaaSStatus.UNKNOWN
        
        return result
    
    def get_found_workspaces(self, results: List[SaaSProbeResult]) -> List[SaaSProbeResult]:
        """Filter results to only those with found workspaces"""
        return [r for r in results if r.status == SaaSStatus.WORKSPACE_FOUND]

