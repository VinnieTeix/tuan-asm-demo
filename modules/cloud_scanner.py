"""
Cloud Asset Discovery Module
Finds unmanaged cloud storage buckets and cloud-hosted infrastructure
"""

import asyncio
import aiohttp
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from enum import Enum
import re
import logging

logger = logging.getLogger(__name__)


class BucketStatus(Enum):
    PUBLIC = "public"           # 200 - publicly accessible (HIGH RISK)
    PRIVATE = "private"         # 403 - exists but private
    NOT_FOUND = "not_found"     # 404 - does not exist
    UNKNOWN = "unknown"
    ERROR = "error"


class CloudProvider(Enum):
    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"


@dataclass
class CloudBucket:
    """Discovered cloud storage bucket"""
    name: str
    provider: CloudProvider
    url: str
    status: BucketStatus
    is_corporate_match: bool = False
    confidence: float = 0.0
    risk_level: str = "low"
    details: Optional[str] = None


@dataclass 
class CloudAsset:
    """Cloud-hosted asset (EC2, App Service, etc.)"""
    domain: str
    provider: CloudProvider
    asset_type: str
    indicators: List[str] = field(default_factory=list)
    confidence: float = 0.0


class CloudScanner:
    """
    Discovers cloud assets via bucket enumeration and fingerprinting
    No API keys required - uses public endpoints only
    """
    
    # Bucket URL patterns for each cloud provider
    BUCKET_PATTERNS = {
        CloudProvider.AWS: [
            "https://{bucket}.s3.amazonaws.com",
            "https://{bucket}.s3-us-east-1.amazonaws.com",
            "https://{bucket}.s3-us-west-2.amazonaws.com",
            "https://s3.amazonaws.com/{bucket}",
        ],
        CloudProvider.GCP: [
            "https://storage.googleapis.com/{bucket}",
            "https://{bucket}.storage.googleapis.com",
        ],
        CloudProvider.AZURE: [
            "https://{bucket}.blob.core.windows.net",
        ]
    }
    
    # Cloud provider fingerprints in HTTP headers
    CLOUD_FINGERPRINTS = {
        CloudProvider.AWS: {
            'headers': ['x-amz-', 'x-amzn-', 'aws-'],
            'server': ['amazons3', 'cloudfront', 'awselb'],
            'error_patterns': ['<Code>AccessDenied</Code>', 'AmazonS3']
        },
        CloudProvider.GCP: {
            'headers': ['x-goog-', 'x-guploader-'],
            'server': ['gse', 'google frontend', 'gws'],
            'error_patterns': ['googleapis', 'google cloud storage']
        },
        CloudProvider.AZURE: {
            'headers': ['x-ms-', 'x-azure-'],
            'server': ['microsoft', 'azure'],
            'error_patterns': ['WindowsAzure', 'Microsoft.WindowsAzure']
        }
    }
    
    def __init__(self, timeout: int = 10, max_concurrent: int = 20):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.timeout),
            headers={'User-Agent': 'Mozilla/5.0 Security Scanner'}
        )
        return self
    
    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()
    
    def generate_bucket_names(
        self,
        company_name: str,
        primary_domain: str,
        secondary_domains: List[str] = None
    ) -> Set[str]:
        """Generate potential bucket names based on company/domain info"""
        bucket_names = set()
        
        # Clean company name
        company_clean = re.sub(r'[^a-z0-9]', '', company_name.lower())
        company_hyphen = re.sub(r'[^a-z0-9]', '-', company_name.lower()).strip('-')
        
        # Extract domain parts
        domain_parts = primary_domain.split('.')
        domain_name = domain_parts[0]
        
        # Base patterns
        base_patterns = [
            company_clean,
            company_hyphen,
            domain_name,
            f"{company_clean}-prod",
            f"{company_clean}-dev",
            f"{company_clean}-staging",
            f"{company_clean}-backup",
            f"{company_clean}-data",
            f"{company_clean}-assets",
            f"{company_clean}-static",
            f"{company_clean}-media",
            f"{company_clean}-logs",
            f"{company_clean}-public",
            f"{company_clean}-private",
            f"{domain_name}-prod",
            f"{domain_name}-dev",
            f"{domain_name}-staging",
            f"{domain_name}-backup",
            f"{domain_name}-www",
            f"{domain_name}-cdn",
            f"{domain_name}-assets",
            f"www-{domain_name}",
            f"static-{domain_name}",
            f"media-{domain_name}",
            f"backup-{company_clean}",
            f"backups-{company_clean}",
        ]
        
        bucket_names.update(base_patterns)
        
        # Add secondary domain patterns
        if secondary_domains:
            for sec_domain in secondary_domains:
                sec_parts = sec_domain.split('.')
                sec_name = sec_parts[0]
                bucket_names.add(sec_name)
                bucket_names.add(f"{sec_name}-prod")
                bucket_names.add(f"{sec_name}-dev")
        
        # Filter out invalid bucket names
        valid_buckets = set()
        for name in bucket_names:
            # Bucket name validation (simplified)
            if name and len(name) >= 3 and len(name) <= 63:
                # Must start and end with alphanumeric
                if re.match(r'^[a-z0-9][a-z0-9\-]*[a-z0-9]$', name):
                    valid_buckets.add(name)
                elif len(name) >= 3 and re.match(r'^[a-z0-9]{3,}$', name):
                    valid_buckets.add(name)
        
        return valid_buckets
    
    async def check_bucket(
        self,
        bucket_name: str,
        provider: CloudProvider
    ) -> List[CloudBucket]:
        """Check if a bucket exists for a given provider"""
        results = []
        patterns = self.BUCKET_PATTERNS.get(provider, [])
        
        for pattern in patterns[:2]:  # Limit patterns per provider
            url = pattern.format(bucket=bucket_name)
            result = await self._check_bucket_url(bucket_name, provider, url)
            if result and result.status != BucketStatus.NOT_FOUND:
                results.append(result)
                break  # Found it, no need to check other patterns
        
        return results
    
    async def _check_bucket_url(
        self,
        bucket_name: str,
        provider: CloudProvider,
        url: str
    ) -> Optional[CloudBucket]:
        """Check a specific bucket URL"""
        async with self._semaphore:
            try:
                async with self._session.head(url, allow_redirects=False) as response:
                    status = BucketStatus.UNKNOWN
                    risk_level = "low"
                    details = None
                    
                    if response.status == 200:
                        status = BucketStatus.PUBLIC
                        risk_level = "high"
                        details = "Publicly accessible bucket!"
                    elif response.status == 403:
                        status = BucketStatus.PRIVATE
                        risk_level = "medium"
                        details = "Bucket exists but access is denied"
                    elif response.status == 404:
                        status = BucketStatus.NOT_FOUND
                        return None  # Don't report non-existent buckets
                    elif response.status in [301, 302]:
                        # Might still exist, follow redirect
                        status = BucketStatus.PRIVATE
                        risk_level = "low"
                        details = "Bucket redirects"
                    
                    return CloudBucket(
                        name=bucket_name,
                        provider=provider,
                        url=url,
                        status=status,
                        is_corporate_match=True,
                        confidence=0.8 if status != BucketStatus.UNKNOWN else 0.3,
                        risk_level=risk_level,
                        details=details
                    )
                    
            except asyncio.TimeoutError:
                return None
            except Exception as e:
                logger.debug(f"Bucket check error for {url}: {e}")
                return None
    
    async def scan_all_buckets(
        self,
        company_name: str,
        primary_domain: str,
        secondary_domains: List[str] = None
    ) -> List[CloudBucket]:
        """Scan for all potential buckets across all providers"""
        
        bucket_names = self.generate_bucket_names(
            company_name, primary_domain, secondary_domains
        )
        
        logger.info(f"Checking {len(bucket_names)} potential bucket names...")
        
        all_results = []
        tasks = []
        
        for bucket_name in bucket_names:
            for provider in CloudProvider:
                tasks.append(self.check_bucket(bucket_name, provider))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, list):
                all_results.extend(result)
            elif isinstance(result, Exception):
                logger.debug(f"Bucket scan error: {result}")
        
        return all_results
    
    async def fingerprint_cloud_infrastructure(
        self,
        domains: List[str]
    ) -> List[CloudAsset]:
        """Detect cloud infrastructure from domain HTTP responses"""
        assets = []
        
        for domain in domains[:30]:  # Limit to avoid too many requests
            asset = await self._fingerprint_domain(domain)
            if asset:
                assets.append(asset)
        
        return assets
    
    async def _fingerprint_domain(self, domain: str) -> Optional[CloudAsset]:
        """Fingerprint a single domain for cloud indicators"""
        async with self._semaphore:
            try:
                url = f"https://{domain}"
                async with self._session.get(
                    url,
                    allow_redirects=True,
                    ssl=False
                ) as response:
                    headers = dict(response.headers)
                    
                    # Check each cloud provider's fingerprints
                    for provider, fingerprints in self.CLOUD_FINGERPRINTS.items():
                        indicators = []
                        
                        # Check headers
                        header_str = str(headers).lower()
                        for pattern in fingerprints['headers']:
                            if pattern in header_str:
                                indicators.append(f"Header: {pattern}")
                        
                        # Check server header
                        server = headers.get('Server', '').lower()
                        for pattern in fingerprints['server']:
                            if pattern in server:
                                indicators.append(f"Server: {pattern}")
                        
                        if indicators:
                            asset_type = self._determine_asset_type(headers, provider)
                            return CloudAsset(
                                domain=domain,
                                provider=provider,
                                asset_type=asset_type,
                                indicators=indicators,
                                confidence=min(0.3 * len(indicators), 0.9)
                            )
                            
            except Exception as e:
                logger.debug(f"Fingerprint error for {domain}: {e}")
            
            return None
    
    def _determine_asset_type(
        self,
        headers: Dict[str, str],
        provider: CloudProvider
    ) -> str:
        """Determine the type of cloud asset from headers"""
        header_str = str(headers).lower()
        
        if provider == CloudProvider.AWS:
            if 'cloudfront' in header_str:
                return "CloudFront CDN"
            elif 'elb' in header_str or 'awselb' in header_str:
                return "Elastic Load Balancer"
            elif 's3' in header_str:
                return "S3 Static Hosting"
            else:
                return "EC2 / AWS Service"
        
        elif provider == CloudProvider.GCP:
            if 'gse' in header_str:
                return "App Engine"
            elif 'gws' in header_str:
                return "Google Web Server"
            else:
                return "GCP Compute / Service"
        
        elif provider == CloudProvider.AZURE:
            if 'azure' in header_str and 'app' in header_str:
                return "App Service"
            elif 'blob' in header_str:
                return "Blob Storage"
            else:
                return "Azure Service"
        
        return "Unknown Cloud Asset"
    
    def get_risk_summary(
        self,
        buckets: List[CloudBucket],
        assets: List[CloudAsset]
    ) -> Dict:
        """Generate risk summary for discovered cloud resources"""
        summary = {
            "total_buckets": len(buckets),
            "public_buckets": 0,
            "private_buckets": 0,
            "cloud_assets": len(assets),
            "high_risk_count": 0,
            "providers": {}
        }
        
        for bucket in buckets:
            provider_name = bucket.provider.value
            if provider_name not in summary["providers"]:
                summary["providers"][provider_name] = {"buckets": 0, "assets": 0}
            summary["providers"][provider_name]["buckets"] += 1
            
            if bucket.status == BucketStatus.PUBLIC:
                summary["public_buckets"] += 1
                summary["high_risk_count"] += 1
            elif bucket.status == BucketStatus.PRIVATE:
                summary["private_buckets"] += 1
        
        for asset in assets:
            provider_name = asset.provider.value
            if provider_name not in summary["providers"]:
                summary["providers"][provider_name] = {"buckets": 0, "assets": 0}
            summary["providers"][provider_name]["assets"] += 1
        
        return summary

