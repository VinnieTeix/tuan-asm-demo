#!/usr/bin/env python3
"""
ASM+ OSINT Scanner
AI-Driven Attack Surface Management Demonstrator

A minimal, fully OSINT-based scanner that discovers:
- Forgotten domains (via Certificate Transparency)
- Shadow SaaS workspaces
- Unmanaged cloud assets

Usage:
    python asm_scanner.py --company "Acme Corp" --domain "acme.com"
    python asm_scanner.py --config config.json
"""

import asyncio
import argparse
import json
import sys
import time
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

# Rich for pretty console output
try:
    from rich.console import Console
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
    from rich.table import Table
    from rich.panel import Panel
    from rich.live import Live
    from rich import print as rprint
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

# Import scanner modules
from modules.ct_scanner import CTScanner
from modules.dns_resolver import DNSResolver, DomainStatus
from modules.fingerprinter import Fingerprinter
from modules.saas_prober import SaaSProber, SaaSStatus
from modules.cloud_scanner import CloudScanner, BucketStatus, CloudProvider
from modules.scorer import ExposureScorer
from modules.reporter import ReportGenerator
from modules.ai_analyzer import AIAnalyzer, AIConfig, create_ai_config_from_env

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@dataclass
class ScanConfig:
    """Configuration for ASM scan"""
    company_name: str
    primary_domain: str
    secondary_domains: List[str] = None
    known_ip_ranges: List[str] = None
    output_dir: str = "./output"
    timeout: int = 180  # 3 minutes max
    verbose: bool = False
    # AI Configuration
    ai_enabled: bool = True
    ai_api_key: str = ""
    ai_model: str = "gpt-4.1-nano"  # Cheapest model
    
    def __post_init__(self):
        self.secondary_domains = self.secondary_domains or []
        self.known_ip_ranges = self.known_ip_ranges or []


class ASMScanner:
    """Main ASM+ OSINT Scanner orchestrator"""
    
    def __init__(self, config: ScanConfig):
        self.config = config
        self.console = Console() if RICH_AVAILABLE else None
        self.results = {
            'domains': {'active': [], 'orphaned': [], 'misconfigured': [], 'unknown': []},
            'saas': [],
            'cloud': {'buckets': [], 'assets': []}
        }
        self.ai_analysis = None  # Will hold AI analysis results
    
    def print_banner(self):
        """Display scanner banner"""
        banner = """
╔═══════════════════════════════════════════════════════════════╗
║                    ASM+ OSINT Scanner                         ║
║          AI-Driven Attack Surface Management Demo             ║
╚═══════════════════════════════════════════════════════════════╝
        """
        if RICH_AVAILABLE:
            self.console.print(Panel(banner, style="bold blue"))
        else:
            print(banner)
    
    def print_config(self):
        """Display scan configuration"""
        ai_status = f"✓ {self.config.ai_model}" if (self.config.ai_enabled and self.config.ai_api_key) else "✗ Disabled"
        
        if RICH_AVAILABLE:
            table = Table(title="Scan Configuration")
            table.add_column("Parameter", style="cyan")
            table.add_column("Value", style="green")
            
            table.add_row("Company", self.config.company_name)
            table.add_row("Primary Domain", self.config.primary_domain)
            table.add_row("Secondary Domains", ", ".join(self.config.secondary_domains) or "None")
            table.add_row("IP Ranges", ", ".join(self.config.known_ip_ranges) or "None")
            table.add_row("Output Directory", self.config.output_dir)
            table.add_row("AI Analysis", ai_status)
            
            self.console.print(table)
        else:
            print(f"\nScan Configuration:")
            print(f"  Company: {self.config.company_name}")
            print(f"  Primary Domain: {self.config.primary_domain}")
            print(f"  Secondary Domains: {self.config.secondary_domains}")
            print(f"  AI Analysis: {ai_status}")
    
    async def run_scan(self) -> Dict[str, Any]:
        """Execute the full ASM scan"""
        start_time = time.time()
        
        self.print_banner()
        self.print_config()
        
        if RICH_AVAILABLE:
            self.console.print("\n[bold yellow]Starting OSINT scan...[/bold yellow]\n")
        else:
            print("\nStarting OSINT scan...\n")
        
        try:
            # Phase 1: Certificate Transparency Scan
            await self._phase_ct_scan()
            
            # Phase 2: DNS Resolution & Classification
            await self._phase_dns_scan()
            
            # Phase 3: Website Fingerprinting
            await self._phase_fingerprint()
            
            # Phase 4: SaaS Workspace Detection
            await self._phase_saas_scan()
            
            # Phase 5: Cloud Asset Discovery
            await self._phase_cloud_scan()
            
        except asyncio.TimeoutError:
            logger.warning("Scan timeout reached - generating partial results")
        except Exception as e:
            logger.error(f"Scan error: {e}")
            raise
        
        # Calculate scan duration
        scan_duration = time.time() - start_time
        
        # Phase 6: Scoring
        exposure_score = await self._phase_scoring()
        
        # Phase 7: AI Analysis (if enabled)
        await self._phase_ai_analysis(exposure_score.total_score)
        
        # Phase 8: Report Generation
        return await self._phase_reporting(scan_duration, exposure_score)
    
    async def _phase_ct_scan(self):
        """Phase 1: Query Certificate Transparency logs"""
        self._print_phase("Phase 1/6: Certificate Transparency Scan")
        
        async with CTScanner(timeout=30) as scanner:
            ct_results = await scanner.scan_all(
                company_name=self.config.company_name,
                primary_domain=self.config.primary_domain,
                secondary_domains=self.config.secondary_domains
            )
            
            # Extract unique domains
            self.discovered_domains = scanner.extract_unique_domains(ct_results)
            
            # Filter out known domains
            known = {self.config.primary_domain} | set(self.config.secondary_domains)
            self.discovered_domains = self.discovered_domains - known
            
            self._print_result(f"Discovered {len(self.discovered_domains)} unique domains from CT logs")
    
    async def _phase_dns_scan(self):
        """Phase 2: DNS resolution and classification"""
        self._print_phase("Phase 2/6: DNS Resolution")
        
        if not self.discovered_domains:
            self._print_result("No domains to resolve")
            self.dns_results = {}
            return
        
        # Limit domains for demo
        domains_to_check = list(self.discovered_domains)[:100]
        
        resolver = DNSResolver(timeout=5, max_concurrent=20)
        self.dns_results = await resolver.resolve_domains(domains_to_check)
        
        # Count by status
        resolved = sum(1 for r in self.dns_results.values() if r.has_dns)
        self._print_result(f"Resolved {resolved}/{len(domains_to_check)} domains")
    
    async def _phase_fingerprint(self):
        """Phase 3: Website fingerprinting and similarity analysis"""
        self._print_phase("Phase 3/6: Website Fingerprinting")
        
        # Get domains that have DNS
        domains_with_dns = [
            domain for domain, result in self.dns_results.items()
            if result.has_dns
        ]
        
        if not domains_with_dns:
            self._print_result("No domains to fingerprint")
            return
        
        # Limit for demo
        domains_to_fingerprint = domains_with_dns[:50]
        
        async with Fingerprinter(timeout=10, max_concurrent=15) as fp:
            # First, fingerprint the primary domain as reference
            primary_fp = await fp.fingerprint_domain(self.config.primary_domain)
            
            # Fingerprint discovered domains
            fingerprints = await fp.fingerprint_domains(domains_to_fingerprint)
            
            # Classify each domain
            for domain, dns_result in self.dns_results.items():
                if domain not in fingerprints:
                    if not dns_result.has_dns:
                        self.results['domains']['unknown'].append({
                            'domain': domain,
                            'status': 'unresolvable'
                        })
                    continue
                
                web_fp = fingerprints[domain]
                status = fp.classify_domain_status(web_fp, dns_result.has_dns)
                
                # Calculate similarity to primary domain
                similarity = fp.calculate_similarity(web_fp, primary_fp)
                
                domain_data = {
                    'domain': domain,
                    'http_status': web_fp.status_code,
                    'title': web_fp.title,
                    'is_https': web_fp.is_https,
                    'technologies': web_fp.technologies,
                    'corporate_match': similarity.is_probable_corporate,
                    'corporate_score': round(similarity.overall_score, 2),
                    'dns_records': {
                        'A': dns_result.a_records,
                        'CNAME': dns_result.cname_records
                    }
                }
                
                if status == 'active':
                    self.results['domains']['active'].append(domain_data)
                elif status == 'orphaned':
                    self.results['domains']['orphaned'].append(domain_data)
                elif status == 'misconfigured':
                    self.results['domains']['misconfigured'].append(domain_data)
                else:
                    self.results['domains']['unknown'].append(domain_data)
        
        active = len(self.results['domains']['active'])
        orphaned = len(self.results['domains']['orphaned'])
        misconfigured = len(self.results['domains']['misconfigured'])
        
        self._print_result(f"Classified: {active} active, {orphaned} orphaned, {misconfigured} misconfigured")
    
    async def _phase_saas_scan(self):
        """Phase 4: Shadow SaaS detection"""
        self._print_phase("Phase 4/6: Shadow SaaS Detection")
        
        async with SaaSProber(timeout=15, max_concurrent=5) as prober:
            saas_results = await prober.probe_all_services(self.config.primary_domain)
            
            # Store results
            for result in saas_results:
                self.results['saas'].append({
                    'service': result.service,
                    'status': result.status.value,
                    'workspace_name': result.workspace_name,
                    'confidence': result.confidence,
                    'risk_level': result.risk_level,
                    'details': result.details
                })
            
            found = len(prober.get_found_workspaces(saas_results))
            self._print_result(f"Found {found} SaaS workspaces tied to domain")
    
    async def _phase_cloud_scan(self):
        """Phase 5: Cloud asset discovery"""
        self._print_phase("Phase 5/6: Cloud Asset Discovery")
        
        async with CloudScanner(timeout=10, max_concurrent=20) as scanner:
            # Scan for storage buckets
            buckets = await scanner.scan_all_buckets(
                company_name=self.config.company_name,
                primary_domain=self.config.primary_domain,
                secondary_domains=self.config.secondary_domains
            )
            
            for bucket in buckets:
                self.results['cloud']['buckets'].append({
                    'name': bucket.name,
                    'provider': bucket.provider.value,
                    'url': bucket.url,
                    'status': bucket.status.value,
                    'risk_level': bucket.risk_level,
                    'details': bucket.details
                })
            
            # Fingerprint cloud infrastructure on discovered domains
            domains_with_dns = [
                domain for domain, result in self.dns_results.items()
                if result.has_dns
            ][:30]
            
            cloud_assets = await scanner.fingerprint_cloud_infrastructure(domains_with_dns)
            
            for asset in cloud_assets:
                self.results['cloud']['assets'].append({
                    'domain': asset.domain,
                    'provider': asset.provider.value,
                    'asset_type': asset.asset_type,
                    'indicators': asset.indicators,
                    'confidence': asset.confidence
                })
            
            bucket_count = len(buckets)
            asset_count = len(cloud_assets)
            public_count = len([b for b in buckets if b.status == BucketStatus.PUBLIC])
            
            self._print_result(
                f"Found {bucket_count} buckets ({public_count} public), "
                f"{asset_count} cloud-hosted assets"
            )
    
    async def _phase_scoring(self):
        """Phase 6: Calculate exposure score"""
        self._print_phase("Phase 6/6: Calculating Exposure Score")
        
        scorer = ExposureScorer()
        exposure_score = scorer.calculate_score(
            domains_data=self.results['domains'],
            saas_data=self.results['saas'],
            cloud_data=self.results['cloud']
        )
        
        self._print_result(f"Exposure Score: {exposure_score.total_score}/100 ({exposure_score.risk_level})")
        return exposure_score
    
    async def _phase_ai_analysis(self, exposure_score: float):
        """Phase 7: AI-powered analysis (optional)"""
        if not self.config.ai_enabled or not self.config.ai_api_key:
            if RICH_AVAILABLE:
                self.console.print("\n[dim]⊘ AI Analysis: Skipped (no API key)[/dim]")
            else:
                print("\n⊘ AI Analysis: Skipped (no API key)")
            return
        
        self._print_phase("🤖 AI Analysis (Mammouth)")
        
        ai_config = AIConfig(
            api_key=self.config.ai_api_key,
            model=self.config.ai_model,
            enabled=True,
            max_tokens=500  # Keep responses concise
        )
        
        try:
            async with AIAnalyzer(ai_config) as analyzer:
                self.ai_analysis = await analyzer.analyze_scan_results(
                    company_name=self.config.company_name,
                    primary_domain=self.config.primary_domain,
                    domains_data=self.results['domains'],
                    saas_data=self.results['saas'],
                    cloud_data=self.results['cloud'],
                    exposure_score=exposure_score
                )
                
                if self.ai_analysis.success:
                    self._print_result(
                        f"Analysis complete ({self.ai_analysis.tokens_used} tokens, "
                        f"model: {self.ai_analysis.model_used})"
                    )
                else:
                    self._print_result(f"Analysis fallback: {self.ai_analysis.error}")
                    
        except Exception as e:
            logger.warning(f"AI analysis failed: {e}")
            self._print_result(f"AI analysis skipped: {str(e)[:50]}")
    
    async def _phase_reporting(self, scan_duration: float, exposure_score) -> Dict[str, Any]:
        """Phase 8: Generate reports"""
        self._print_phase("Generating Report")
        
        # Generate reports
        reporter = ReportGenerator(output_dir=self.config.output_dir)
        report_output = reporter.generate_reports(
            company_name=self.config.company_name,
            primary_domain=self.config.primary_domain,
            domains_data=self.results['domains'],
            saas_data=self.results['saas'],
            cloud_data=self.results['cloud'],
            exposure_score=exposure_score,
            scan_duration=scan_duration,
            ai_analysis=self.ai_analysis  # Pass AI analysis to reporter
        )
        
        # Print summary
        self._print_summary(exposure_score, report_output)
        
        return report_output['report_data']
    
    def _print_phase(self, phase_name: str):
        """Print phase header"""
        if RICH_AVAILABLE:
            self.console.print(f"\n[bold cyan]▶ {phase_name}[/bold cyan]")
        else:
            print(f"\n▶ {phase_name}")
    
    def _print_result(self, message: str):
        """Print phase result"""
        if RICH_AVAILABLE:
            self.console.print(f"  [green]✓[/green] {message}")
        else:
            print(f"  ✓ {message}")
    
    def _print_summary(self, score, report_output: Dict):
        """Print final summary"""
        if RICH_AVAILABLE:
            self.console.print("\n")
            
            # Score panel
            risk_colors = {
                'low': 'green',
                'medium': 'yellow',
                'high': 'red',
                'critical': 'bold red'
            }
            color = risk_colors.get(score.risk_level, 'white')
            
            score_panel = Panel(
                f"[bold]Exposure Score: [{color}]{score.total_score}/100[/{color}][/bold]\n"
                f"Risk Level: [{color}]{score.risk_level.upper()}[/{color}]\n\n"
                f"{score.summary}",
                title="📊 Assessment Results",
                border_style="blue"
            )
            self.console.print(score_panel)
            
            # Category breakdown
            table = Table(title="Category Breakdown")
            table.add_column("Category", style="cyan")
            table.add_column("Score", justify="right")
            table.add_column("Weight", justify="right")
            table.add_column("Risk", style="bold")
            table.add_column("Findings", justify="right")
            
            for cs in score.category_scores:
                risk_style = risk_colors.get(cs.risk_level, 'white')
                table.add_row(
                    cs.category,
                    f"{cs.raw_score}/3",
                    f"{cs.weight*100:.0f}%",
                    f"[{risk_style}]{cs.risk_level.upper()}[/{risk_style}]",
                    str(cs.findings_count)
                )
            
            self.console.print(table)
            
            # Output files
            self.console.print(f"\n[bold green]Reports generated:[/bold green]")
            self.console.print(f"  📄 JSON: {report_output['json_path']}")
            self.console.print(f"  📝 Markdown: {report_output['markdown_path']}")
            
        else:
            print(f"\n{'='*60}")
            print(f"EXPOSURE SCORE: {score.total_score}/100 ({score.risk_level.upper()})")
            print(f"{'='*60}")
            print(f"\n{score.summary}")
            print(f"\nReports generated:")
            print(f"  JSON: {report_output['json_path']}")
            print(f"  Markdown: {report_output['markdown_path']}")


def parse_args() -> argparse.Namespace:
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description="ASM+ OSINT Scanner - Attack Surface Management Demo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python asm_scanner.py --company "Acme Corp" --domain "acme.com"
  python asm_scanner.py --config config.json
  python asm_scanner.py -c "Acme" -d "acme.com" -s "acme.io,acme.net" -o ./reports
  
  # With AI analysis (Mammouth API)
  python asm_scanner.py -c "Acme" -d "acme.com" --ai-key "your-api-key"
  
  # Or set environment variable:
  set MAMMOUTH_API_KEY=your-api-key
  python asm_scanner.py -c "Acme" -d "acme.com"
        """
    )
    
    parser.add_argument(
        '-c', '--company',
        help='Company name to scan'
    )
    parser.add_argument(
        '-d', '--domain',
        help='Primary domain to scan'
    )
    parser.add_argument(
        '-s', '--secondary',
        help='Secondary domains (comma-separated)'
    )
    parser.add_argument(
        '-i', '--ip-ranges',
        help='Known IP ranges (comma-separated, CIDR notation)'
    )
    parser.add_argument(
        '-o', '--output',
        default='./output',
        help='Output directory for reports (default: ./output)'
    )
    parser.add_argument(
        '--config',
        help='Path to JSON config file'
    )
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    
    # AI Analysis options
    ai_group = parser.add_argument_group('AI Analysis (Mammouth API)')
    ai_group.add_argument(
        '--ai-key',
        help='Mammouth API key (or set MAMMOUTH_API_KEY env var)'
    )
    ai_group.add_argument(
        '--ai-model',
        default='gpt-4.1-nano',
        help='AI model to use (default: gpt-4.1-nano - cheapest)'
    )
    ai_group.add_argument(
        '--no-ai',
        action='store_true',
        help='Disable AI analysis'
    )
    
    return parser.parse_args()


def load_config(args: argparse.Namespace) -> ScanConfig:
    """Load configuration from args or config file"""
    import os
    
    # Get AI config (from args or environment)
    ai_api_key = args.ai_key or os.environ.get('MAMMOUTH_API_KEY', '')
    ai_model = args.ai_model or os.environ.get('MAMMOUTH_MODEL', 'gpt-4.1-nano')
    ai_enabled = not args.no_ai
    
    if args.config:
        # Load from config file
        config_path = Path(args.config)
        if not config_path.exists():
            print(f"Error: Config file not found: {args.config}")
            sys.exit(1)
        
        with open(config_path) as f:
            config_data = json.load(f)
        
        # AI config can be in file too
        if 'ai' in config_data:
            ai_api_key = ai_api_key or config_data['ai'].get('api_key', '')
            ai_model = config_data['ai'].get('model', ai_model)
            ai_enabled = config_data['ai'].get('enabled', ai_enabled)
        
        return ScanConfig(
            company_name=config_data.get('company_name', ''),
            primary_domain=config_data.get('primary_domain', ''),
            secondary_domains=config_data.get('secondary_domains', []),
            known_ip_ranges=config_data.get('known_ip_ranges', []),
            output_dir=args.output,
            verbose=args.verbose,
            ai_enabled=ai_enabled,
            ai_api_key=ai_api_key,
            ai_model=ai_model
        )
    
    else:
        # Load from command line args
        if not args.company or not args.domain:
            print("Error: --company and --domain are required (or use --config)")
            sys.exit(1)
        
        secondary = args.secondary.split(',') if args.secondary else []
        ip_ranges = args.ip_ranges.split(',') if args.ip_ranges else []
        
        return ScanConfig(
            company_name=args.company,
            primary_domain=args.domain,
            secondary_domains=[s.strip() for s in secondary],
            known_ip_ranges=[r.strip() for r in ip_ranges],
            output_dir=args.output,
            verbose=args.verbose,
            ai_enabled=ai_enabled,
            ai_api_key=ai_api_key,
            ai_model=ai_model
        )


async def main():
    """Main entry point"""
    args = parse_args()
    config = load_config(args)
    
    if config.verbose:
        logging.getLogger().setLevel(logging.DEBUG)
    
    scanner = ASMScanner(config)
    
    try:
        results = await asyncio.wait_for(
            scanner.run_scan(),
            timeout=config.timeout
        )
        
        # Print final JSON summary to stdout if no rich
        if not RICH_AVAILABLE:
            print("\n" + "="*60)
            print("SCAN COMPLETE")
            print("="*60)
        
    except asyncio.TimeoutError:
        print(f"\nScan timeout ({config.timeout}s) - partial results may be available")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nScan interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\nScan failed: {e}")
        if config.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())

