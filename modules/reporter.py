"""
Report Generation Module
Generates JSON and Markdown reports from scan results
"""

import json
from datetime import datetime
from typing import Dict, List, Any, Optional
from pathlib import Path
from dataclasses import asdict
import logging

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates formatted reports from ASM scan results"""
    
    def __init__(self, output_dir: str = "./output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_reports(
        self,
        company_name: str,
        primary_domain: str,
        domains_data: Dict[str, Any],
        saas_data: List[Dict],
        cloud_data: Dict[str, Any],
        exposure_score: Any,
        scan_duration: float = 0,
        ai_analysis: Any = None
    ) -> Dict[str, str]:
        """
        Generate both JSON and Markdown reports
        
        Returns:
            Dict with 'json_path' and 'markdown_path' keys
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain_slug = primary_domain.replace('.', '_')
        
        # Build the unified report data
        report_data = self._build_report_data(
            company_name=company_name,
            primary_domain=primary_domain,
            domains_data=domains_data,
            saas_data=saas_data,
            cloud_data=cloud_data,
            exposure_score=exposure_score,
            scan_duration=scan_duration,
            timestamp=timestamp,
            ai_analysis=ai_analysis
        )
        
        # Generate JSON report
        json_filename = f"report_{domain_slug}_{timestamp}.json"
        json_path = self.output_dir / json_filename
        self._write_json_report(report_data, json_path)
        
        # Generate Markdown report
        md_filename = f"report_{domain_slug}_{timestamp}.md"
        md_path = self.output_dir / md_filename
        self._write_markdown_report(report_data, md_path)
        
        return {
            'json_path': str(json_path),
            'markdown_path': str(md_path),
            'report_data': report_data
        }
    
    def _build_report_data(
        self,
        company_name: str,
        primary_domain: str,
        domains_data: Dict[str, Any],
        saas_data: List[Dict],
        cloud_data: Dict[str, Any],
        exposure_score: Any,
        scan_duration: float,
        timestamp: str,
        ai_analysis: Any = None
    ) -> Dict[str, Any]:
        """Build the unified report data structure"""
        
        # Process domains into report format
        domains_list = []
        
        for status_type in ['active', 'orphaned', 'misconfigured', 'unknown']:
            for domain_info in domains_data.get(status_type, []):
                if isinstance(domain_info, dict):
                    domains_list.append({
                        'domain': domain_info.get('domain', ''),
                        'status': status_type,
                        'dns_records': domain_info.get('dns_records', {}),
                        'http_status': domain_info.get('http_status'),
                        'title': domain_info.get('title'),
                        'corporate_match': domain_info.get('corporate_match', False),
                        'corporate_score': domain_info.get('corporate_score', 0)
                    })
                else:
                    domains_list.append({
                        'domain': str(domain_info),
                        'status': status_type
                    })
        
        # Process SaaS data
        shadow_saas_list = []
        for saas in saas_data:
            if saas.get('status') == 'workspace_found':
                shadow_saas_list.append({
                    'service': saas.get('service', ''),
                    'workspace_name': saas.get('workspace_name'),
                    'confidence': saas.get('confidence', 0),
                    'risk_level': saas.get('risk_level', 'medium'),
                    'details': saas.get('details')
                })
        
        # Process cloud data
        cloud_assets_list = []
        
        for bucket in cloud_data.get('buckets', []):
            cloud_assets_list.append({
                'type': 'storage_bucket',
                'name': bucket.get('name', ''),
                'provider': bucket.get('provider', ''),
                'url': bucket.get('url', ''),
                'status': bucket.get('status', ''),
                'risk_level': bucket.get('risk_level', 'low'),
                'details': bucket.get('details')
            })
        
        for asset in cloud_data.get('assets', []):
            cloud_assets_list.append({
                'type': asset.get('asset_type', 'cloud_asset'),
                'name': asset.get('domain', ''),
                'provider': asset.get('provider', ''),
                'indicators': asset.get('indicators', []),
                'confidence': asset.get('confidence', 0)
            })
        
        # Build exposure score section
        score_data = {
            'total_score': exposure_score.total_score,
            'risk_level': exposure_score.risk_level,
            'categories': []
        }
        
        for cs in exposure_score.category_scores:
            score_data['categories'].append({
                'name': cs.category,
                'raw_score': cs.raw_score,
                'weighted_score': round(cs.weighted_score, 2),
                'weight': cs.weight,
                'findings': cs.findings_count,
                'risk_level': cs.risk_level,
                'details': cs.details
            })
        
        # Build AI analysis section
        ai_data = None
        if ai_analysis and ai_analysis.success:
            ai_data = {
                'executive_summary': ai_analysis.executive_summary,
                'top_risks': ai_analysis.top_risks,
                'prioritized_actions': ai_analysis.prioritized_actions,
                'score_explanation': ai_analysis.risk_score_explanation,
                'model_used': ai_analysis.model_used,
                'tokens_used': ai_analysis.tokens_used
            }
        
        # Use AI summary if available, otherwise use default
        summary = ai_analysis.executive_summary if (ai_analysis and ai_analysis.success and ai_analysis.executive_summary) else exposure_score.summary
        
        # Get recommendations - ensure it's always a list
        recommendations = exposure_score.recommendations or []
        if ai_analysis and ai_analysis.success and ai_analysis.prioritized_actions:
            recommendations = ai_analysis.prioritized_actions
        
        return {
            'meta': {
                'company_name': company_name,
                'primary_domain': primary_domain,
                'scan_timestamp': timestamp,
                'scan_duration_seconds': round(scan_duration, 2),
                'scanner_version': '1.1.0',
                'ai_enabled': ai_analysis is not None and ai_analysis.success
            },
            'domains': domains_list,
            'shadow_saas': shadow_saas_list,
            'cloud_assets': cloud_assets_list,
            'exposure_score': score_data['total_score'],
            'risk_level': score_data['risk_level'],
            'score_breakdown': score_data,
            'summary': summary,
            'recommendations': recommendations,
            'ai_analysis': ai_data
        }
    
    def _write_json_report(self, data: Dict, path: Path) -> None:
        """Write JSON report to file"""
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"JSON report written to: {path}")
    
    def _write_markdown_report(self, data: Dict, path: Path) -> None:
        """Write Markdown report to file"""
        md_content = self._generate_markdown(data)
        with open(path, 'w', encoding='utf-8') as f:
            f.write(md_content)
        logger.info(f"Markdown report written to: {path}")
    
    def _generate_markdown(self, data: Dict) -> str:
        """Generate Markdown content from report data"""
        meta = data['meta']
        lines = []
        
        # Header
        lines.append(f"# ASM+ Security Assessment Report")
        lines.append("")
        lines.append(f"**Company:** {meta['company_name']}")
        lines.append(f"**Primary Domain:** {meta['primary_domain']}")
        lines.append(f"**Scan Date:** {meta['scan_timestamp']}")
        lines.append(f"**Duration:** {meta['scan_duration_seconds']}s")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        risk_level = data.get('risk_level', 'unknown').upper()
        lines.append(f"**Exposure Score:** {data['exposure_score']}/100 ({risk_level})")
        lines.append("")
        
        # Show AI-generated summary if available
        ai_analysis = data.get('ai_analysis')
        if ai_analysis and ai_analysis.get('model_used'):
            lines.append(f"🤖 *AI-Enhanced Analysis ({ai_analysis['model_used']})*")
            lines.append("")
        
        summary = data.get('summary') or "Scan complete. Review findings below."
        lines.append(summary)
        lines.append("")
        
        # Score Breakdown
        lines.append("### Score Breakdown")
        lines.append("")
        lines.append("| Category | Score | Weight | Risk Level | Findings |")
        lines.append("|----------|-------|--------|------------|----------|")
        
        score_breakdown = data.get('score_breakdown') or {}
        categories = score_breakdown.get('categories') or []
        for cat in categories:
            lines.append(
                f"| {cat.get('name', 'N/A')} | {cat.get('raw_score', 0)}/3 | {cat.get('weight', 0)*100:.0f}% | "
                f"{cat.get('risk_level', 'unknown').upper()} | {cat.get('findings', 0)} |"
            )
        lines.append("")
        
        # Forgotten Domains
        lines.append("## 1. Forgotten Domains")
        lines.append("")
        
        domains = data.get('domains') or []
        if domains:
            # Group by status
            active = [d for d in domains if d.get('status') == 'active']
            orphaned = [d for d in domains if d.get('status') == 'orphaned']
            misconfigured = [d for d in domains if d.get('status') == 'misconfigured']
            
            lines.append(f"**Total Discovered:** {len(domains)} domains")
            lines.append(f"- Active: {len(active)}")
            lines.append(f"- Orphaned: {len(orphaned)}")
            lines.append(f"- Misconfigured: {len(misconfigured)}")
            lines.append("")
            
            if orphaned or misconfigured:
                lines.append("### High Priority Domains")
                lines.append("")
                lines.append("| Domain | Status | HTTP Status | Notes |")
                lines.append("|--------|--------|-------------|-------|")
                
                for d in (orphaned + misconfigured)[:20]:  # Limit to 20
                    http = d.get('http_status') or 'N/A'
                    title = d.get('title') or ''
                    notes = str(title)[:30]
                    lines.append(f"| {d.get('domain', 'N/A')} | {d.get('status', 'unknown')} | {http} | {notes} |")
                lines.append("")
        else:
            lines.append("No additional domains discovered beyond known assets.")
            lines.append("")
        
        # Shadow SaaS
        lines.append("## 2. Shadow SaaS Workspaces")
        lines.append("")
        
        saas = data.get('shadow_saas') or []
        if saas:
            lines.append(f"**Workspaces Found:** {len(saas)}")
            lines.append("")
            lines.append("| Service | Workspace | Confidence | Risk |")
            lines.append("|---------|-----------|------------|------|")
            
            for s in saas:
                workspace_raw = s.get('workspace_name') or 'Detected'
                workspace = str(workspace_raw)[:25]
                conf = f"{s.get('confidence', 0)*100:.0f}%"
                risk = s.get('risk_level', 'medium').upper()
                lines.append(
                    f"| {s.get('service', 'Unknown')} | {workspace} | {conf} | {risk} |"
                )
            lines.append("")
        else:
            lines.append("No shadow SaaS workspaces detected.")
            lines.append("")
        
        # Cloud Assets
        lines.append("## 3. Unmanaged Cloud Assets")
        lines.append("")
        
        cloud = data.get('cloud_assets') or []
        if cloud:
            buckets = [c for c in cloud if c.get('type') == 'storage_bucket']
            other = [c for c in cloud if c.get('type') != 'storage_bucket']
            
            lines.append(f"**Total Found:** {len(cloud)} assets")
            lines.append(f"- Storage Buckets: {len(buckets)}")
            lines.append(f"- Other Cloud Resources: {len(other)}")
            lines.append("")
            
            if buckets:
                lines.append("### Storage Buckets")
                lines.append("")
                lines.append("| Bucket Name | Provider | Status | Risk |")
                lines.append("|-------------|----------|--------|------|")
                
                for b in buckets[:15]:
                    status = b.get('status') or 'unknown'
                    risk_level = b.get('risk_level') or 'low'
                    risk = '🔴 HIGH' if status == 'public' else risk_level.upper()
                    lines.append(f"| {b.get('name', 'N/A')} | {b.get('provider', 'N/A')} | {status} | {risk} |")
                lines.append("")
            
            if other:
                lines.append("### Cloud Infrastructure")
                lines.append("")
                lines.append("| Asset | Provider | Type | Confidence |")
                lines.append("|-------|----------|------|------------|")
                
                for a in other[:10]:
                    conf = f"{a.get('confidence', 0)*100:.0f}%"
                    lines.append(f"| {a.get('name', 'N/A')} | {a.get('provider', 'N/A')} | {a.get('type', 'N/A')} | {conf} |")
                lines.append("")
        else:
            lines.append("No unmanaged cloud assets detected.")
            lines.append("")
        
        # Recommendations
        lines.append("## 4. Recommendations")
        lines.append("")
        
        recommendations = data.get('recommendations') or []
        if recommendations:
            for i, rec in enumerate(recommendations, 1):
                lines.append(f"{i}. {rec}")
                lines.append("")
        else:
            lines.append("No specific recommendations at this time.")
            lines.append("")
        
        # Top Risks
        lines.append("## 5. Top Risks")
        lines.append("")
        
        # Use AI-identified risks if available
        ai_analysis = data.get('ai_analysis')
        ai_top_risks = ai_analysis.get('top_risks') if ai_analysis else None
        
        if ai_top_risks and isinstance(ai_top_risks, list) and len(ai_top_risks) > 0:
            lines.append("*🤖 AI-Prioritized Risks:*")
            lines.append("")
            for i, risk in enumerate(ai_top_risks[:5], 1):
                if isinstance(risk, dict):
                    severity = risk.get('severity', 'medium').upper()
                    risk_name = risk.get('risk', 'Unknown')
                    lines.append(f"{i}. **[{severity}] {risk_name}**")
                    if risk.get('reason'):
                        lines.append(f"   - {risk['reason']}")
                    lines.append("")
        else:
            risks = self._identify_top_risks(data)
            if risks:
                for i, risk in enumerate(risks[:5], 1):
                    lines.append(f"{i}. **{risk['title']}** - {risk['description']}")
                    lines.append("")
            else:
                lines.append("No critical risks identified at this time.")
                lines.append("")
        
        # AI Analysis Details (if available)
        if ai_analysis:
            lines.append("## 6. AI Analysis Details")
            lines.append("")
            lines.append(f"**Model:** {ai_analysis.get('model_used', 'N/A')}")
            lines.append(f"**Tokens Used:** {ai_analysis.get('tokens_used', 0)}")
            lines.append("")
            
            if ai_analysis.get('score_explanation'):
                lines.append("### Score Explanation")
                lines.append("")
                lines.append(ai_analysis['score_explanation'])
                lines.append("")
        
        # Footer
        lines.append("---")
        lines.append("")
        ai_note = " with AI-enhanced analysis (Mammouth API)" if ai_analysis else ""
        lines.append(f"*This report was generated by ASM+ OSINT Scanner v1.1{ai_note}.*")
        lines.append("*For demonstration purposes only. Results should be verified manually.*")
        
        return "\n".join(lines)
    
    def _identify_top_risks(self, data: Dict) -> List[Dict]:
        """Identify and prioritize top risks from findings"""
        risks = []
        
        # Check for public buckets (critical)
        public_buckets = [
            c for c in data['cloud_assets']
            if c.get('type') == 'storage_bucket' and c.get('status') == 'public'
        ]
        for bucket in public_buckets:
            risks.append({
                'title': f"Public Storage Bucket: {bucket['name']}",
                'description': "Publicly accessible cloud storage may expose sensitive data.",
                'severity': 'critical'
            })
        
        # Check for high-risk SaaS
        high_risk_saas = [s for s in data['shadow_saas'] if s.get('risk_level') == 'high']
        for saas in high_risk_saas:
            risks.append({
                'title': f"Shadow {saas['service']} Workspace",
                'description': "Unmanaged workspace may contain corporate data outside IT control.",
                'severity': 'high'
            })
        
        # Check for orphaned domains
        orphaned = [d for d in data['domains'] if d.get('status') == 'orphaned']
        if len(orphaned) > 3:
            risks.append({
                'title': f"{len(orphaned)} Orphaned Domains",
                'description': "Multiple domains with DNS but no active services - potential subdomain takeover risk.",
                'severity': 'high'
            })
        
        # Check for misconfigured domains
        misconfigured = [d for d in data['domains'] if d.get('status') == 'misconfigured']
        if misconfigured:
            risks.append({
                'title': f"{len(misconfigured)} Misconfigured Domains",
                'description': "Domains returning error responses may indicate security misconfigurations.",
                'severity': 'medium'
            })
        
        # Sort by severity
        severity_order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}
        risks.sort(key=lambda x: severity_order.get(x['severity'], 4))
        
        return risks

