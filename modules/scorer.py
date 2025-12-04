"""
Exposure Scoring Module
Calculates risk scores based on discovered assets
"""

from typing import Dict, List, Any
from dataclasses import dataclass
import logging

logger = logging.getLogger(__name__)


@dataclass
class CategoryScore:
    """Score for a single category"""
    category: str
    raw_score: float  # 1-3 scale
    weighted_score: float
    weight: float
    findings_count: int
    risk_level: str  # low, medium, high
    details: str


@dataclass
class ExposureScore:
    """Overall exposure score result"""
    total_score: float  # 0-100 scale
    risk_level: str  # low, medium, high, critical
    category_scores: List[CategoryScore]
    summary: str
    recommendations: List[str]


class ExposureScorer:
    """
    Calculates exposure scores based on the demo formula:
    
    Category Weights:
    - Forgotten domains: 0.4
    - Shadow SaaS: 0.3
    - Unmanaged cloud: 0.3
    
    Severity Scores:
    - High = 3
    - Medium = 2
    - Low = 1
    
    Final Score = Σ(category_score × weight) scaled to 0-100
    """
    
    WEIGHTS = {
        'domains': 0.4,
        'shadow_saas': 0.3,
        'cloud_assets': 0.3
    }
    
    SEVERITY_SCORES = {
        'high': 3,
        'medium': 2,
        'low': 1
    }
    
    # Thresholds for category risk levels
    DOMAIN_THRESHOLDS = {
        'high': 10,      # 10+ orphaned/misconfigured domains
        'medium': 5,     # 5-9 domains
        'low': 0         # 0-4 domains
    }
    
    SAAS_THRESHOLDS = {
        'high': 5,       # 5+ shadow SaaS found
        'medium': 3,     # 3-4 shadow SaaS
        'low': 0         # 0-2 shadow SaaS
    }
    
    CLOUD_THRESHOLDS = {
        'high': 3,       # Any public buckets or 3+ private
        'medium': 1,     # 1-2 private buckets
        'low': 0         # No buckets found
    }
    
    def __init__(self):
        self.max_raw_score = sum(self.WEIGHTS.values()) * self.SEVERITY_SCORES['high']
    
    def calculate_score(
        self,
        domains_data: Dict[str, Any],
        saas_data: List[Dict],
        cloud_data: Dict[str, Any]
    ) -> ExposureScore:
        """
        Calculate overall exposure score from scan results
        
        Args:
            domains_data: Dict with 'orphaned', 'misconfigured', 'active' lists
            saas_data: List of found SaaS workspaces
            cloud_data: Dict with 'buckets' and 'assets' lists
        """
        category_scores = []
        
        # Score domains
        domains_score = self._score_domains(domains_data)
        category_scores.append(domains_score)
        
        # Score SaaS
        saas_score = self._score_saas(saas_data)
        category_scores.append(saas_score)
        
        # Score cloud assets
        cloud_score = self._score_cloud(cloud_data)
        category_scores.append(cloud_score)
        
        # Calculate total weighted score
        total_weighted = sum(cs.weighted_score for cs in category_scores)
        
        # Scale to 0-100
        total_score = (total_weighted / self.max_raw_score) * 100
        total_score = min(100, max(0, total_score))
        
        # Determine overall risk level
        risk_level = self._get_overall_risk_level(total_score)
        
        # Generate summary and recommendations
        summary = self._generate_summary(total_score, category_scores)
        recommendations = self._generate_recommendations(category_scores)
        
        return ExposureScore(
            total_score=round(total_score, 1),
            risk_level=risk_level,
            category_scores=category_scores,
            summary=summary,
            recommendations=recommendations
        )
    
    def _score_domains(self, domains_data: Dict[str, Any]) -> CategoryScore:
        """Score the forgotten domains category"""
        orphaned = len(domains_data.get('orphaned', []))
        misconfigured = len(domains_data.get('misconfigured', []))
        
        problem_count = orphaned + misconfigured
        
        # Determine risk level
        if problem_count >= self.DOMAIN_THRESHOLDS['high']:
            risk_level = 'high'
            raw_score = 3
        elif problem_count >= self.DOMAIN_THRESHOLDS['medium']:
            risk_level = 'medium'
            raw_score = 2
        else:
            risk_level = 'low'
            raw_score = 1
        
        # Apply weight
        weight = self.WEIGHTS['domains']
        weighted_score = raw_score * weight
        
        details = f"{orphaned} orphaned, {misconfigured} misconfigured domains"
        
        return CategoryScore(
            category="Forgotten Domains",
            raw_score=raw_score,
            weighted_score=weighted_score,
            weight=weight,
            findings_count=problem_count,
            risk_level=risk_level,
            details=details
        )
    
    def _score_saas(self, saas_data: List[Dict]) -> CategoryScore:
        """Score the shadow SaaS category"""
        # Filter to only confirmed workspaces
        found_count = len([s for s in saas_data if s.get('status') == 'workspace_found'])
        
        # Count high-risk SaaS (like Slack, GitHub, Atlassian)
        high_risk_count = len([
            s for s in saas_data 
            if s.get('status') == 'workspace_found' and s.get('risk_level') == 'high'
        ])
        
        # Determine risk level (weight high-risk SaaS more)
        effective_count = found_count + high_risk_count  # Double-count high risk
        
        if effective_count >= self.SAAS_THRESHOLDS['high']:
            risk_level = 'high'
            raw_score = 3
        elif effective_count >= self.SAAS_THRESHOLDS['medium']:
            risk_level = 'medium'
            raw_score = 2
        else:
            risk_level = 'low'
            raw_score = 1
        
        weight = self.WEIGHTS['shadow_saas']
        weighted_score = raw_score * weight
        
        details = f"{found_count} SaaS workspaces found ({high_risk_count} high-risk)"
        
        return CategoryScore(
            category="Shadow SaaS",
            raw_score=raw_score,
            weighted_score=weighted_score,
            weight=weight,
            findings_count=found_count,
            risk_level=risk_level,
            details=details
        )
    
    def _score_cloud(self, cloud_data: Dict[str, Any]) -> CategoryScore:
        """Score the unmanaged cloud category"""
        buckets = cloud_data.get('buckets', [])
        assets = cloud_data.get('assets', [])
        
        public_buckets = len([b for b in buckets if b.get('status') == 'public'])
        private_buckets = len([b for b in buckets if b.get('status') == 'private'])
        cloud_assets = len(assets)
        
        total_findings = public_buckets + private_buckets + cloud_assets
        
        # Public buckets are critical
        if public_buckets > 0 or total_findings >= self.CLOUD_THRESHOLDS['high']:
            risk_level = 'high'
            raw_score = 3
        elif total_findings >= self.CLOUD_THRESHOLDS['medium']:
            risk_level = 'medium'
            raw_score = 2
        else:
            risk_level = 'low'
            raw_score = 1
        
        weight = self.WEIGHTS['cloud_assets']
        weighted_score = raw_score * weight
        
        details = f"{public_buckets} public buckets, {private_buckets} private buckets, {cloud_assets} cloud assets"
        
        return CategoryScore(
            category="Unmanaged Cloud",
            raw_score=raw_score,
            weighted_score=weighted_score,
            weight=weight,
            findings_count=total_findings,
            risk_level=risk_level,
            details=details
        )
    
    def _get_overall_risk_level(self, score: float) -> str:
        """Determine overall risk level from total score"""
        if score >= 75:
            return 'critical'
        elif score >= 50:
            return 'high'
        elif score >= 25:
            return 'medium'
        else:
            return 'low'
    
    def _generate_summary(
        self,
        total_score: float,
        category_scores: List[CategoryScore]
    ) -> str:
        """Generate human-readable summary"""
        risk_level = self._get_overall_risk_level(total_score)
        
        high_risk_categories = [cs for cs in category_scores if cs.risk_level == 'high']
        
        summary_parts = [
            f"Overall Exposure Score: {total_score:.1f}/100 ({risk_level.upper()} risk)"
        ]
        
        if high_risk_categories:
            categories = ', '.join([cs.category for cs in high_risk_categories])
            summary_parts.append(f"Critical areas requiring attention: {categories}")
        
        total_findings = sum(cs.findings_count for cs in category_scores)
        summary_parts.append(f"Total findings across all categories: {total_findings}")
        
        return ". ".join(summary_parts) + "."
    
    def _generate_recommendations(
        self,
        category_scores: List[CategoryScore]
    ) -> List[str]:
        """Generate prioritized recommendations based on findings"""
        recommendations = []
        
        # Sort by weighted score (highest risk first)
        sorted_scores = sorted(
            category_scores,
            key=lambda x: x.weighted_score,
            reverse=True
        )
        
        for cs in sorted_scores:
            if cs.category == "Forgotten Domains" and cs.risk_level != 'low':
                recommendations.append(
                    "DOMAINS: Review and decommission orphaned domains. "
                    "Update DNS records for misconfigured assets. "
                    "Implement domain monitoring."
                )
            
            elif cs.category == "Shadow SaaS" and cs.risk_level != 'low':
                recommendations.append(
                    "SAAS: Audit discovered SaaS workspaces for corporate data. "
                    "Implement SSO/SAML where possible. "
                    "Create SaaS usage policy and discovery process."
                )
            
            elif cs.category == "Unmanaged Cloud" and cs.risk_level != 'low':
                recommendations.append(
                    "CLOUD: Immediately review any public storage buckets. "
                    "Implement cloud asset inventory management. "
                    "Enable bucket logging and access policies."
                )
        
        if not recommendations:
            recommendations.append(
                "Current exposure is low. Continue monitoring and "
                "implement regular security assessments."
            )
        
        return recommendations

