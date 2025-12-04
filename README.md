# ASM+ OSINT Scanner

**AI-Driven Attack Surface Management Demonstrator**

A minimal, fully OSINT-based scanner that discovers an organization's forgotten assets, shadow SaaS workspaces, and unmanaged cloud resources.

## Features

- 🔍 **Forgotten Domains Discovery** - Certificate Transparency log analysis, DNS classification, website fingerprinting
- 🌐 **Shadow SaaS Detection** - Probes 10+ popular SaaS platforms for existing workspaces
- ☁️ **Cloud Asset Enumeration** - Discovers S3, GCS, and Azure blob storage buckets
- 📊 **Exposure Scoring** - Risk-weighted scoring from 0-100
- 🤖 **AI-Enhanced Analysis** - Optional Mammouth API integration for intelligent insights
- 📝 **Automated Reporting** - JSON + Markdown output

## Requirements

- Python 3.9+
- Internet connection
- No API keys required for basic scanning
- Optional: Mammouth API key for AI-enhanced analysis

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### Quick Start

```bash
python asm_scanner.py --company "Acme Corp" --domain "acme.com"
```

### Full Options

```bash
python asm_scanner.py \
  --company "Acme Corp" \
  --domain "acme.com" \
  --secondary "acmecorp.io,acme-cloud.com" \
  --ip-ranges "10.0.0.0/8,192.168.1.0/24" \
  --output "./reports"
```

### Using Config File

```bash
python asm_scanner.py --config config.json
```

Example `config.json`:
```json
{
  "company_name": "Acme Corp",
  "primary_domain": "acme.com",
  "secondary_domains": ["acmecorp.io", "acme-cloud.com"],
  "known_ip_ranges": [],
  "ai": {
    "enabled": true,
    "model": "gpt-4.1-nano",
    "api_key": "your-mammouth-api-key"
  }
}
```

## AI-Enhanced Analysis (Mammouth API)

The scanner supports optional AI-powered analysis via Mammouth API. This provides:
- 🎯 Intelligent executive summaries
- 📋 AI-prioritized risk rankings
- 💡 Smart remediation recommendations
- 📊 Score explanations

### Setup

1. Get your API key from [Mammouth](https://mammouth.ai)
2. Set it via environment variable or command line:

```bash
# Option 1: Environment variable
set MAMMOUTH_API_KEY=your-api-key
python asm_scanner.py -c "Acme" -d "acme.com"

# Option 2: Command line
python asm_scanner.py -c "Acme" -d "acme.com" --ai-key "your-api-key"

# Option 3: Config file (see example above)
```

### Available Models (sorted by cost, cheapest first)

| Model | Best For |
|-------|----------|
| `gpt-4.1-nano` | Budget-friendly, fast (default) |
| `gpt-5-nano` | Latest nano model |
| `gemini-2.5-flash` | Fast, cost-effective |
| `claude-3-5-haiku-20241022` | Quality on budget |
| `grok-3-mini` | Alternative option |

### Token Usage

The scanner is optimized for minimal token usage (~500 tokens per scan):
- Single consolidated API call per scan
- Structured JSON responses
- Concise prompts

### Disable AI

```bash
python asm_scanner.py -c "Acme" -d "acme.com" --no-ai
```

## Output

The scanner generates two files:

1. **`report_<domain>_<timestamp>.json`** - Machine-readable results
2. **`report_<domain>_<timestamp>.md`** - Human-friendly Markdown report

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      ASM+ OSINT Scanner                         │
├─────────────────────────────────────────────────────────────────┤
│  Input: company_name, primary_domain, secondary_domains, IPs    │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ CT Scanner   │  │ SaaS Prober  │  │ Cloud Bucket Scanner │   │
│  │              │  │              │  │                      │   │
│  │ - crt.sh API │  │ - Slack      │  │ - AWS S3             │   │
│  │ - DNS lookup │  │ - Notion     │  │ - Google Cloud       │   │
│  │ - HTTP probe │  │ - GitHub     │  │ - Azure Blob         │   │
│  │ - Fingerprint│  │ - Airtable   │  │ - Header analysis    │   │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘   │
│         │                 │                      │               │
│         └─────────────────┴──────────────────────┘               │
│                           │                                      │
│                    ┌──────▼───────┐                              │
│                    │   Scoring    │                              │
│                    │   Engine     │                              │
│                    └──────┬───────┘                              │
│                           │                                      │
│                    ┌──────▼───────┐                              │
│                    │   Reporter   │                              │
│                    │  JSON + MD   │                              │
│                    └──────────────┘                              │
└─────────────────────────────────────────────────────────────────┘
```

## Scan Categories

### 1. Forgotten Domains
- Queries Certificate Transparency logs (crt.sh)
- Classifies domains as: `active`, `orphaned`, `misconfigured`
- Fingerprints for corporate asset matching

### 2. Shadow SaaS
- Probes workspace lookup endpoints
- Detects: Slack, Notion, GitHub, Airtable, Asana, Monday, Miro, Trello, Figma, Linear

### 3. Cloud Assets
- Enumerates bucket naming patterns
- Checks AWS S3, Google Cloud Storage, Azure Blob
- Fingerprints cloud-hosted infrastructure

## Exposure Scoring

| Category | Weight | Score Range |
|----------|--------|-------------|
| Forgotten Domains | 40% | Low=1, Medium=2, High=3 |
| Shadow SaaS | 30% | Low=1, Medium=2, High=3 |
| Unmanaged Cloud | 30% | Low=1, Medium=2, High=3 |

**Formula:** `Exposure Score = Σ(category_score × weight) × scale_factor`

## Legal Disclaimer

This tool performs passive OSINT reconnaissance only. It does not:
- Attempt unauthorized access
- Exploit vulnerabilities
- Store or exfiltrate data

**Always obtain proper authorization before scanning any organization.**

## License

MIT License - For demonstration purposes only.

