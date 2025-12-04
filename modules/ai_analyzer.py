"""
AI Analysis Module using Mammouth API
Provides intelligent analysis of ASM scan results
"""

import os
import json
import logging
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
import asyncio

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except ImportError:
    AIOHTTP_AVAILABLE = False

logger = logging.getLogger(__name__)


@dataclass
class AIConfig:
    """Configuration for AI analysis"""
    api_key: str
    model: str = "gpt-4.1-nano"  # Cheapest model by default
    base_url: str = "https://api.mammouth.ai/v1"
    max_tokens: int = 500  # Keep responses concise to save tokens
    temperature: float = 0.3  # Lower = more focused/deterministic
    enabled: bool = True


@dataclass
class AIAnalysisResult:
    """Result from AI analysis"""
    executive_summary: str
    top_risks: List[Dict[str, str]]
    prioritized_actions: List[str]
    risk_score_explanation: str
    model_used: str
    tokens_used: int = 0
    success: bool = True
    error: Optional[str] = None


# Available models sorted by cost (cheapest first)
BUDGET_MODELS = [
    "gpt-4.1-nano",
    "gpt-5-nano", 
    "gemini-2.5-flash",
    "claude-3-5-haiku-20241022",
    "grok-3-mini",
    "mistral-small-3.2-24b-instruct",
    "gpt-4.1-mini",
    "gpt-5-mini",
]


class AIAnalyzer:
    """
    AI-powered analysis of ASM scan results using Mammouth API
    
    Designed for minimal token usage:
    - Single consolidated API call per scan
    - Structured JSON output
    - Concise prompts
    """
    
    SYSTEM_PROMPT = """You are a cybersecurity expert analyzing Attack Surface Management scan results.
Provide concise, actionable analysis in JSON format. Be direct and prioritize by risk severity.
Focus on: forgotten assets, shadow IT, cloud misconfigurations, and subdomain takeover risks."""

    def __init__(self, config: AIConfig):
        self.config = config
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def __aenter__(self):
        if AIOHTTP_AVAILABLE and self.config.enabled:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=60),
                headers={
                    "Authorization": f"Bearer {self.config.api_key}",
                    "Content-Type": "application/json"
                }
            )
        return self
    
    async def __aexit__(self, *args):
        if self._session:
            await self._session.close()
    
    def _build_analysis_prompt(
        self,
        company_name: str,
        primary_domain: str,
        domains_summary: Dict[str, int],
        saas_findings: List[Dict],
        cloud_findings: List[Dict],
        exposure_score: float
    ) -> str:
        """Build a token-efficient prompt with scan results"""
        
        # Summarize domains compactly
        domain_text = f"Domains: {domains_summary.get('total', 0)} found"
        if domains_summary.get('orphaned', 0) > 0:
            domain_text += f", {domains_summary['orphaned']} orphaned"
        if domains_summary.get('misconfigured', 0) > 0:
            domain_text += f", {domains_summary['misconfigured']} misconfigured"
        
        # Summarize SaaS compactly
        saas_text = "SaaS: None found"
        if saas_findings:
            services = [s.get('service', 'Unknown') for s in saas_findings[:5]]
            saas_text = f"SaaS workspaces: {', '.join(services)}"
        
        # Summarize cloud compactly
        cloud_text = "Cloud: None found"
        if cloud_findings:
            public = len([c for c in cloud_findings if c.get('status') == 'public'])
            private = len([c for c in cloud_findings if c.get('status') == 'private'])
            cloud_text = f"Cloud assets: {len(cloud_findings)} total"
            if public > 0:
                cloud_text += f", {public} PUBLIC buckets (critical!)"
            if private > 0:
                cloud_text += f", {private} private buckets"
        
        prompt = f"""Analyze this ASM scan for {company_name} ({primary_domain}):

FINDINGS:
- {domain_text}
- {saas_text}
- {cloud_text}
- Exposure Score: {exposure_score}/100

Respond in JSON:
{{"executive_summary":"2-3 sentence overview","top_risks":[{{"risk":"name","severity":"critical/high/medium/low","reason":"why"}}],"prioritized_actions":["action1","action2","action3"],"score_explanation":"why this score"}}"""

        return prompt
    
    async def analyze_scan_results(
        self,
        company_name: str,
        primary_domain: str,
        domains_data: Dict[str, Any],
        saas_data: List[Dict],
        cloud_data: Dict[str, Any],
        exposure_score: float
    ) -> AIAnalysisResult:
        """
        Perform AI analysis of scan results
        Makes a single API call to minimize token usage
        """
        
        if not self.config.enabled:
            return self._get_fallback_result("AI analysis disabled")
        
        if not self.config.api_key:
            return self._get_fallback_result("No API key configured")
        
        if not AIOHTTP_AVAILABLE:
            return self._get_fallback_result("aiohttp not installed")
        
        # Build compact summaries
        domains_summary = {
            'total': sum(len(v) for v in domains_data.values() if isinstance(v, list)),
            'orphaned': len(domains_data.get('orphaned', [])),
            'misconfigured': len(domains_data.get('misconfigured', [])),
            'active': len(domains_data.get('active', []))
        }
        
        # Filter to found SaaS only
        saas_findings = [s for s in saas_data if s.get('status') == 'workspace_found']
        
        # Combine cloud findings
        cloud_findings = cloud_data.get('buckets', []) + cloud_data.get('assets', [])
        
        # Build prompt
        prompt = self._build_analysis_prompt(
            company_name=company_name,
            primary_domain=primary_domain,
            domains_summary=domains_summary,
            saas_findings=saas_findings,
            cloud_findings=cloud_findings,
            exposure_score=exposure_score
        )
        
        # Make API call
        try:
            result = await self._call_api(prompt)
            return result
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            return self._get_fallback_result(str(e))
    
    async def _call_api(self, prompt: str) -> AIAnalysisResult:
        """Make the actual API call to Mammouth"""
        
        url = f"{self.config.base_url}/chat/completions"
        
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "response_format": {"type": "json_object"}  # Request JSON response
        }
        
        async with self._session.post(url, json=payload) as response:
            if response.status != 200:
                error_text = await response.text()
                raise Exception(f"API error {response.status}: {error_text[:200]}")
            
            data = await response.json()
            
            # Extract response
            content = data.get("choices", [{}])[0].get("message", {}).get("content", "{}")
            usage = data.get("usage", {})
            tokens_used = usage.get("total_tokens", 0)
            
            # Parse JSON response
            try:
                analysis = json.loads(content)
            except json.JSONDecodeError:
                # If not valid JSON, wrap in structure
                analysis = {
                    "executive_summary": content[:500],
                    "top_risks": [],
                    "prioritized_actions": [],
                    "score_explanation": ""
                }
            
            return AIAnalysisResult(
                executive_summary=analysis.get("executive_summary", "Analysis complete."),
                top_risks=analysis.get("top_risks", []),
                prioritized_actions=analysis.get("prioritized_actions", []),
                risk_score_explanation=analysis.get("score_explanation", ""),
                model_used=self.config.model,
                tokens_used=tokens_used,
                success=True
            )
    
    def _get_fallback_result(self, reason: str) -> AIAnalysisResult:
        """Return a fallback result when AI is unavailable"""
        return AIAnalysisResult(
            executive_summary="AI analysis unavailable. Review findings manually.",
            top_risks=[],
            prioritized_actions=["Review all findings manually", "Prioritize public exposures"],
            risk_score_explanation="Score calculated using weighted formula.",
            model_used="none",
            tokens_used=0,
            success=False,
            error=reason
        )
    
    @staticmethod
    def get_cheapest_model() -> str:
        """Return the cheapest available model"""
        return BUDGET_MODELS[0]
    
    @staticmethod
    def list_budget_models() -> List[str]:
        """List models sorted by estimated cost (cheapest first)"""
        return BUDGET_MODELS.copy()


def create_ai_config_from_env() -> AIConfig:
    """Create AI config from environment variables"""
    return AIConfig(
        api_key=os.environ.get("MAMMOUTH_API_KEY", ""),
        model=os.environ.get("MAMMOUTH_MODEL", "gpt-4.1-nano"),
        base_url=os.environ.get("MAMMOUTH_BASE_URL", "https://api.mammouth.ai/v1"),
        max_tokens=int(os.environ.get("MAMMOUTH_MAX_TOKENS", "500")),
        enabled=os.environ.get("MAMMOUTH_ENABLED", "true").lower() == "true"
    )

