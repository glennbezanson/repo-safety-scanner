#!/usr/bin/env python3
"""
Repo Safety Scanner v2 - Comprehensive repository security scanning.

Combines:
- TruffleHog for secrets detection (800+ types, git history, verified)
- Gitleaks for secondary coverage (entropy-based, fast)
- Presidio for PII detection (NLP-based)
- Custom patterns for company data AND common secrets patterns often missed

Key improvements over v1:
- Scans full git history, not just current files
- Additional secret patterns (connection strings, JWTs, base64)
- Notebook cell output scanning
- Higher PII threshold with smarter filtering
- High-risk file detection (.env, dumps, backups, logs)
- Removed false-positive-prone patterns (Azure AD Client Secret, PERSON, LOCATION, NRP)
"""

import argparse
import json
import os
import subprocess
import sys
import re
import tempfile
import shutil
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional
from collections import defaultdict

# Optional imports
try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False

try:
    import httpx
    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False

try:
    from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
    PRESIDIO_AVAILABLE = True
except ImportError:
    PRESIDIO_AVAILABLE = False


# =============================================================================
# BUILT-IN PATTERNS - Common secrets that scanners sometimes miss
# =============================================================================

BUILTIN_SECRET_PATTERNS = [
    # ==========================================================================
    # CONNECTION STRINGS - High confidence, specific formats
    # ==========================================================================
    {
        'name': 'azure_storage_connection',
        'regex': r'DefaultEndpointsProtocol=https?;.*AccountKey=[A-Za-z0-9+/=]{86,}',
        'severity': 'critical',
        'description': 'Azure Storage connection string'
    },
    {
        'name': 'azure_sql_connection',
        'regex': r'Server=[\w.-]+\.database\.windows\.net.*Password=[^;]+',
        'severity': 'critical',
        'description': 'Azure SQL connection string'
    },
    {
        'name': 'mongodb_uri',
        'regex': r'mongodb(\+srv)?://[^:]+:[^@]+@[^\s"\']+',
        'severity': 'critical',
        'description': 'MongoDB connection string with credentials'
    },
    {
        'name': 'postgres_uri',
        'regex': r'postgres(ql)?://[^:]+:[^@]+@[^\s"\']+',
        'severity': 'critical',
        'description': 'PostgreSQL connection string with credentials'
    },
    {
        'name': 'mysql_uri',
        'regex': r'mysql://[^:]+:[^@]+@[^\s"\']+',
        'severity': 'critical',
        'description': 'MySQL connection string with credentials'
    },
    {
        'name': 'redis_uri',
        'regex': r'redis://[^:]*:[^@]+@[^\s"\']+',
        'severity': 'critical',
        'description': 'Redis connection string with credentials'
    },

    # ==========================================================================
    # API KEYS - Specific prefixes, low false positive rate
    # ==========================================================================
    {
        'name': 'openai_key_legacy',
        'regex': r'sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}',
        'severity': 'critical',
        'description': 'OpenAI API key (legacy format)'
    },
    {
        'name': 'openai_key_project',
        'regex': r'sk-proj-[A-Za-z0-9_-]{80,}',
        'severity': 'critical',
        'description': 'OpenAI project API key'
    },
    {
        'name': 'anthropic_key',
        'regex': r'sk-ant-api03-[A-Za-z0-9_-]{90,}',
        'severity': 'critical',
        'description': 'Anthropic API key'
    },
    {
        'name': 'stripe_live_key',
        'regex': r'sk_live_[A-Za-z0-9]{24,}',
        'severity': 'critical',
        'description': 'Stripe live secret key'
    },
    {
        'name': 'stripe_test_key',
        'regex': r'sk_test_[A-Za-z0-9]{24,}',
        'severity': 'high',
        'description': 'Stripe test secret key'
    },
    {
        'name': 'github_pat',
        'regex': r'ghp_[A-Za-z0-9]{36,}',
        'severity': 'critical',
        'description': 'GitHub personal access token'
    },
    {
        'name': 'github_oauth',
        'regex': r'gho_[A-Za-z0-9]{36,}',
        'severity': 'critical',
        'description': 'GitHub OAuth token'
    },
    {
        'name': 'github_app',
        'regex': r'ghu_[A-Za-z0-9]{36,}',
        'severity': 'critical',
        'description': 'GitHub user-to-server token'
    },
    {
        'name': 'github_refresh',
        'regex': r'ghr_[A-Za-z0-9]{36,}',
        'severity': 'critical',
        'description': 'GitHub refresh token'
    },
    {
        'name': 'github_fine_grained',
        'regex': r'github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}',
        'severity': 'critical',
        'description': 'GitHub fine-grained PAT'
    },
    {
        'name': 'slack_token',
        'regex': r'xox[baprs]-[A-Za-z0-9-]{10,}',
        'severity': 'critical',
        'description': 'Slack token'
    },
    {
        'name': 'sendgrid_key',
        'regex': r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}',
        'severity': 'critical',
        'description': 'SendGrid API key'
    },
    {
        'name': 'twilio_key',
        'regex': r'SK[a-f0-9]{32}',
        'severity': 'critical',
        'description': 'Twilio API key'
    },
    {
        'name': 'google_api_key',
        'regex': r'AIza[A-Za-z0-9_-]{35}',
        'severity': 'high',
        'description': 'Google API key'
    },
    {
        'name': 'firebase_key',
        'regex': r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}',
        'severity': 'critical',
        'description': 'Firebase Cloud Messaging key'
    },
    {
        'name': 'npm_token',
        'regex': r'npm_[A-Za-z0-9]{36}',
        'severity': 'critical',
        'description': 'NPM access token'
    },
    {
        'name': 'dockerhub_token',
        'regex': r'dckr_pat_[A-Za-z0-9_-]{27}',
        'severity': 'critical',
        'description': 'Docker Hub PAT'
    },
    {
        'name': 'aws_access_key',
        'regex': r'AKIA[A-Z0-9]{16}',
        'severity': 'critical',
        'description': 'AWS Access Key ID'
    },

    # ==========================================================================
    # AZURE - Specific formats only (removed broad client secret pattern)
    # ==========================================================================
    {
        'name': 'azure_sas_token',
        'regex': r'[?&]sv=\d{4}-\d{2}-\d{2}&.*sig=[A-Za-z0-9%+/=]+',
        'severity': 'critical',
        'description': 'Azure SAS token'
    },

    # ==========================================================================
    # TOKENS & AUTH
    # ==========================================================================
    {
        'name': 'jwt_token',
        'regex': r'eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*',
        'severity': 'high',
        'description': 'JWT token'
    },
    {
        'name': 'bearer_token',
        'regex': r'[Bb]earer\s+[A-Za-z0-9_-]{20,}',
        'severity': 'high',
        'description': 'Bearer authentication token'
    },

    # ==========================================================================
    # PRIVATE KEYS - Header detection
    # ==========================================================================
    {
        'name': 'rsa_private_key',
        'regex': r'-----BEGIN RSA PRIVATE KEY-----',
        'severity': 'critical',
        'description': 'RSA private key'
    },
    {
        'name': 'ec_private_key',
        'regex': r'-----BEGIN EC PRIVATE KEY-----',
        'severity': 'critical',
        'description': 'EC private key'
    },
    {
        'name': 'generic_private_key',
        'regex': r'-----BEGIN PRIVATE KEY-----',
        'severity': 'critical',
        'description': 'PKCS#8 private key'
    },
    {
        'name': 'openssh_private_key',
        'regex': r'-----BEGIN OPENSSH PRIVATE KEY-----',
        'severity': 'critical',
        'description': 'OpenSSH private key'
    },
    {
        'name': 'pgp_private_key',
        'regex': r'-----BEGIN PGP PRIVATE KEY BLOCK-----',
        'severity': 'critical',
        'description': 'PGP private key'
    },
    {
        'name': 'encrypted_private_key',
        'regex': r'-----BEGIN ENCRYPTED PRIVATE KEY-----',
        'severity': 'high',
        'description': 'Encrypted private key (still sensitive)'
    },

    # ==========================================================================
    # GENERIC PATTERNS - Context required, higher false positive risk
    # ==========================================================================
    {
        'name': 'generic_api_key',
        'regex': r'(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'severity': 'high',
        'description': 'Generic API key assignment'
    },
    {
        'name': 'generic_password',
        'regex': r'(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']',
        'severity': 'high',
        'description': 'Hardcoded password',
        'exclude_values': ['password', 'changeme', 'example', 'your_password', 'xxx', '***',
                          'null', 'none', 'undefined', 'password123', 'admin', 'root']
    },

    # ==========================================================================
    # URL WITH CREDENTIALS - Exclude OAuth/MSAL redirect URIs
    # ==========================================================================
    {
        'name': 'url_with_credentials',
        # Fixed: added \s to prevent matching across newlines/spaces
        'regex': r'https?://[^\s/:@]+:[^\s/@]{8,}@(?!login\.|auth\.|oauth\.)[^\s"\']+',
        'severity': 'critical',
        'description': 'URL with embedded credentials'
    },
]

# High-risk files organized by severity level
HIGH_RISK_FILES_CRITICAL = [
    r'^\.env$',
    r'^\.env\.(?!example|sample|template).+$',  # Exclude .env.example, .env.sample, .env.template
    r'credentials\.json$',
    r'credentials\.ya?ml$',
    r'secrets?\.json$',
    r'secrets?\.ya?ml$',
    r'\.htpasswd$',
    r'\.pgpass$',
    r'\.my\.cnf$',
    r'\.npmrc$',
    r'\.pypirc$',
    r'\.netrc$',
    r'\.git-credentials$',
    r'\.docker/config\.json$',
    r'\.dockercfg$',
    r'id_rsa$',
    r'id_dsa$',
    r'id_ecdsa$',
    r'id_ed25519$',
    r'.*\.pem$',
    r'.*\.key$',
    r'.*\.p12$',
    r'.*\.pfx$',
    r'.*\.jks$',
    r'.*\.tfstate$',
    r'.*\.tfstate\.backup$',
    r'terraform\.tfvars$',
    r'.*secret.*\.ya?ml$',
]

HIGH_RISK_FILES_HIGH = [
    r'appsettings\.json$',
    r'appsettings\.(Development|Production|Staging)\.json$',
    r'web\.config$',
    r'app\.config$',
    r'wp-config\.php$',
    r'config\.php$',
    r'local_settings\.py$',
    r'database\.ya?ml$',
    r'.*\.dump$',
    r'.*\.sqlite3?$',
    r'.*\.db$',
]

HIGH_RISK_FILES_MEDIUM = [
    r'.*\.sql$',
    r'.*\.log$',
    r'.*\.bak$',
    r'.*\.backup$',
    r'.*\.old$',
    r'.*~$',
    r'.*\.swp$',
    r'.*\.swo$',
    r'\.bash_history$',
    r'\.zsh_history$',
    r'\.python_history$',
    r'\.psql_history$',
    r'\.mysql_history$',
    r'\.irb_history$',
    r'\.node_repl_history$',
]


@dataclass
class Finding:
    """A single finding from any scanner."""
    category: str      # 'secret', 'pii', 'company_data', 'high_risk_file'
    severity: str      # 'critical', 'high', 'medium', 'low'
    source: str        # 'trufflehog', 'gitleaks', 'presidio', 'custom', 'file_check'
    file: str
    line: Optional[int]
    description: str
    match: str         # Redacted content
    verified: Optional[bool] = None
    in_history: bool = False
    commit: Optional[str] = None


@dataclass
class ScanReport:
    """Complete scan report."""
    repo_path: str
    scan_time: str
    duration_seconds: float
    total_findings: int
    findings_by_category: dict
    findings_by_severity: dict
    findings: list
    safe_to_share: bool
    summary: str
    scan_coverage: Optional[dict] = None





class LLMAnalyzer:
    """Azure AI Foundry Claude integration for findings analysis."""

    def __init__(self, endpoint: str = None, api_key: str = None, deployment: str = 'claude-opus-4-5'):
        self.endpoint = endpoint or os.environ.get('AZURE_AI_ENDPOINT')
        self.api_key = api_key or os.environ.get('AZURE_AI_API_KEY')
        self.deployment = deployment or os.environ.get('AZURE_AI_DEPLOYMENT', 'claude-opus-4-5')

        if not HTTPX_AVAILABLE:
            raise RuntimeError('httpx required for LLM analysis: pip install httpx')

    def generate_review_prompt(self, report: ScanReport) -> str:
        """Generate a prompt for LLM review of scan findings."""
        findings_text = []
        for f in report.findings[:50]:  # Limit to top 50
            line = f"- [{f['severity'].upper()}] {f['file']}:{f['line'] or '?'} - {f['description']}"
            line += f"\n  Match: {f['match']}"
            findings_text.append(line)

        prompt = f"""You are a security analyst reviewing scan findings for a repository.

Repository: {report.repo_path}
Total Findings: {report.total_findings}
Scan Time: {report.scan_time}

Findings by Severity:
{chr(10).join(f'  {k}: {v}' for k, v in report.findings_by_severity.items())}

Findings by Category:
{chr(10).join(f'  {k}: {v}' for k, v in report.findings_by_category.items())}

Detailed Findings:
{chr(10).join(findings_text)}

Please analyze these findings and provide:
1. A brief executive summary (2-3 sentences)
2. Which findings are likely TRUE POSITIVES that need immediate attention
3. Which findings are likely FALSE POSITIVES and can be ignored
4. Recommended remediation steps in priority order
5. Any patterns you notice that suggest systemic issues

Be concise and actionable."""
        return prompt

    def analyze(self, report: ScanReport) -> str:
        """Send findings to Azure Claude for analysis."""
        if not self.endpoint or not self.api_key:
            return 'Error: AZURE_AI_ENDPOINT and AZURE_AI_API_KEY required'

        prompt = self.generate_review_prompt(report)

        url = f"{self.endpoint}/openai/deployments/{self.deployment}/chat/completions?api-version=2024-06-01"
        headers = {'api-key': self.api_key, 'Content-Type': 'application/json'}
        payload = {
            'messages': [{'role': 'user', 'content': prompt}],
            'max_tokens': 2000,
            'temperature': 0.3
        }

        try:
            with httpx.Client(timeout=120) as client:
                response = client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                return data['choices'][0]['message']['content']
        except Exception as e:
            return f'LLM analysis error: {e}'

class Remediator:
    """Remediation engine for fixing security findings."""

    PLACEHOLDERS = {
        "Azure Storage connection string": "DefaultEndpointsProtocol=https;AccountName=YOUR_ACCOUNT;AccountKey=YOUR_KEY;EndpointSuffix=core.windows.net",
        "Azure SQL connection string": "Server=YOUR_SERVER.database.windows.net;Database=YOUR_DB;User Id=YOUR_USER;Password=YOUR_PASSWORD;",
        "MongoDB connection string with credentials": "mongodb://YOUR_USER:YOUR_PASSWORD@YOUR_HOST:27017/YOUR_DB",
        "PostgreSQL connection string with credentials": "postgresql://YOUR_USER:YOUR_PASSWORD@YOUR_HOST:5432/YOUR_DB",
        "MySQL connection string with credentials": "mysql://YOUR_USER:YOUR_PASSWORD@YOUR_HOST:3306/YOUR_DB",
        "Redis connection string with credentials": "redis://:YOUR_PASSWORD@YOUR_HOST:6379",
        "OpenAI API key": "sk-YOUR_OPENAI_API_KEY",
        "Anthropic API key": "sk-ant-api03-YOUR_ANTHROPIC_API_KEY",
        "Stripe live secret key": "sk_live_YOUR_STRIPE_KEY",
        "GitHub personal access token": "ghp_YOUR_GITHUB_TOKEN",
        "Slack token": "xoxb-YOUR_SLACK_TOKEN",
        "AWS Access Key ID": "AKIAIOSFODNN7EXAMPLE",
    }

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def remediate(self, report: ScanReport, wipe_history: bool = True, auto_push: bool = False) -> bool:
        """Remediate findings in a repository."""
        repo_path = report.repo_path

        if not report.findings:
            print("No findings to remediate!")
            return True

        print(f"\n{'='*60}")
        print("  REMEDIATION")
        print(f"{'='*60}\n")

        # Step 1: Fix secrets in current files
        print("[1/3] Fixing secrets in current files...")
        files_fixed = self._fix_secrets_in_files(repo_path, report.findings)
        print(f"      Fixed {files_fixed} files")

        # Step 2: Handle high-risk files
        print("[2/3] Handling high-risk files...")
        self._handle_high_risk_files(repo_path, report.findings)

        # Step 3: Wipe git history if requested
        if wipe_history:
            print("[3/3] Wiping git history...")
            success = self._wipe_git_history(repo_path)
            if success:
                print("      History wiped - single clean commit created")
                if auto_push:
                    print("\n[PUSH] Force pushing to remote...")
                    if self._force_push(repo_path):
                        print("      Pushed successfully")
                    else:
                        print("      Push failed - do it manually")
            else:
                print("      History wipe failed")
                return False
        else:
            print("[3/3] Skipping history wipe")

        print(f"\n{'='*60}")
        print("  REMEDIATION COMPLETE")
        print(f"{'='*60}\n")
        return True

    def _fix_secrets_in_files(self, repo_path: str, findings: list) -> int:
        files_modified = set()
        findings_by_file = defaultdict(list)

        for f in findings:
            if f.get('category') == 'secret' and f.get('match'):
                file_path = os.path.join(repo_path, f['file'])
                findings_by_file[file_path].append(f)

        for file_path, file_findings in findings_by_file.items():
            if not os.path.exists(file_path):
                continue
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as fp:
                    content = fp.read()
                original = content
                for finding in file_findings:
                    match = finding.get('match', '')
                    if match and len(match) > 5 and '*' not in match:
                        placeholder = self.PLACEHOLDERS.get(finding.get('description'), 'YOUR_SECRET_HERE')
                        content = content.replace(match, placeholder)
                if content != original:
                    with open(file_path, 'w', encoding='utf-8') as fp:
                        fp.write(content)
                    files_modified.add(file_path)
            except Exception:
                continue
        return len(files_modified)

    def _handle_high_risk_files(self, repo_path: str, findings: list):
        high_risk = [f for f in findings if f.get('category') == 'high_risk_file']
        if not high_risk:
            print("      No high-risk files to handle")
            return

        gitignore_path = os.path.join(repo_path, '.gitignore')
        existing = set()
        if os.path.exists(gitignore_path):
            with open(gitignore_path, 'r') as f:
                existing = set(line.strip() for line in f if line.strip() and not line.startswith('#'))

        new_ignores = []
        for f in high_risk:
            filename = os.path.basename(f['file'])
            if filename not in existing and f['file'] not in existing:
                new_ignores.append(f['file'])

        if new_ignores:
            with open(gitignore_path, 'a') as f:
                f.write("\n# High-risk files (added by repo-safety-scanner)\n")
                for ignore in new_ignores:
                    f.write(f"{ignore}\n")
            print(f"      Added {len(new_ignores)} entries to .gitignore")

    def _wipe_git_history(self, repo_path: str) -> bool:
        try:
            git_dir = os.path.join(repo_path, '.git')
            if not os.path.isdir(git_dir):
                return True

            # Get remote URL
            remote_url = None
            try:
                result = subprocess.run(["git", "remote", "get-url", "origin"],
                    cwd=repo_path, capture_output=True, text=True)
                if result.returncode == 0:
                    remote_url = result.stdout.strip()
            except (subprocess.SubprocessError, OSError):
                pass

            # Get branch name
            branch = "main"
            try:
                result = subprocess.run(["git", "branch", "--show-current"],
                    cwd=repo_path, capture_output=True, text=True)
                if result.returncode == 0 and result.stdout.strip():
                    branch = result.stdout.strip()
            except (subprocess.SubprocessError, OSError):
                pass

            # Wipe and reinit
            shutil.rmtree(git_dir)
            subprocess.run(["git", "init"], cwd=repo_path, capture_output=True)
            if branch != "master":
                subprocess.run(["git", "branch", "-m", branch], cwd=repo_path, capture_output=True)
            subprocess.run(["git", "add", "-A"], cwd=repo_path, capture_output=True)
            subprocess.run(["git", "commit", "-m", "Initial commit (history cleaned)"],
                cwd=repo_path, capture_output=True)

            if remote_url:
                subprocess.run(["git", "remote", "add", "origin", remote_url],
                    cwd=repo_path, capture_output=True)
            return True
        except Exception:
            return False

    def _force_push(self, repo_path: str) -> bool:
        try:
            result = subprocess.run(["git", "branch", "--show-current"],
                cwd=repo_path, capture_output=True, text=True)
            branch = result.stdout.strip() or "main"
            result = subprocess.run(["git", "push", "--force", "origin", branch],
                cwd=repo_path, capture_output=True, text=True)
            return result.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False


class RepoSafetyScanner:
    def __init__(self, config_path: Optional[str] = None,
                 scan_history: bool = True):

        self.findings: list[Finding] = []
        self.config = self._load_config(config_path)
        self.scan_history = scan_history
        self.file_list = []

        # Compile patterns
        self.builtin_patterns = []
        for p in BUILTIN_SECRET_PATTERNS:
            try:
                self.builtin_patterns.append({
                    **p,
                    'compiled': re.compile(p['regex'], re.IGNORECASE if p.get('case_insensitive') else 0)
                })
            except re.error as e:
                print(f"Bad pattern {p['name']}: {e}")

        self.high_risk_patterns = []
        for pattern in HIGH_RISK_FILES_CRITICAL:
            self.high_risk_patterns.append((re.compile(pattern, re.IGNORECASE), 'critical'))
        for pattern in HIGH_RISK_FILES_HIGH:
            self.high_risk_patterns.append((re.compile(pattern, re.IGNORECASE), 'high'))
        for pattern in HIGH_RISK_FILES_MEDIUM:
            self.high_risk_patterns.append((re.compile(pattern, re.IGNORECASE), 'medium'))


        # Presidio
        if PRESIDIO_AVAILABLE:
            self.analyzer = AnalyzerEngine()
        else:
            self.analyzer = None

    def _load_config(self, config_path: Optional[str]) -> dict:
        default_config = {
            'company_patterns': [],
            'ignore_paths': ['.git', 'node_modules', '__pycache__', '.venv', 'venv', 'vendor', '.terraform', 'dist', 'build'],
            'ignore_files': ['package-lock.json', 'yarn.lock', 'Gemfile.lock', 'poetry.lock'],
            'ignore_extensions': ['.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.webp', '.woff', '.woff2', '.ttf', '.pdf', '.zip', '.exe', '.dll'],
            'pii_entities': ['EMAIL_ADDRESS', 'PHONE_NUMBER', 'CREDIT_CARD', 'US_SSN', 'US_PASSPORT', 'US_DRIVER_LICENSE', 'IBAN_CODE', 'CRYPTO'],
            'pii_confidence_threshold': 0.75,
            'pii_skip_patterns': ['test', 'spec', 'mock', 'fixture', 'example', 'sample', 'demo', 'doc', 'docs'],
        }

        if config_path and Path(config_path).exists() and YAML_AVAILABLE:
            with open(config_path) as f:
                user_config = yaml.safe_load(f) or {}
                default_config.update(user_config)
        return default_config

    def _should_skip_path(self, file_path: str) -> bool:
        path_str = str(file_path)
        for ignore in self.config['ignore_paths']:
            if f'/{ignore}/' in path_str or path_str.startswith(f'{ignore}/') or f'\\{ignore}\\' in path_str:
                return True
        if Path(file_path).name in self.config['ignore_files']:
            return True
        if Path(file_path).suffix.lower() in self.config['ignore_extensions']:
            return True
        return False

    def _is_high_risk_file(self, file_path: str) -> tuple:
        filename = Path(file_path).name
        for pattern, severity in self.high_risk_patterns:
            if pattern.search(filename) or pattern.search(file_path):
                return True, severity
        return False, ''

    def _redact(self, text: str, max_len: int = 30) -> str:
        if not text:
            return '[empty]'
        text = str(text)
        if len(text) <= 8:
            return '*' * len(text)
        visible = min(4, len(text) // 4)
        return text[:visible] + '*' * min(max_len - visible*2, len(text) - visible*2) + text[-visible:]

    def _is_likely_false_positive(self, match: str, context: str = "") -> bool:
        match_lower = match.lower()

        # Example/placeholder email addresses (RFC 2606 reserved + common placeholders)
        example_emails = [
            '@example.com', '@example.org', '@example.net',  # RFC 2606 reserved
            '@domain.com', '@test.com', '@localhost',
            '@evil.com', '@attacker.com', '@malicious.com',  # Security examples
            'user@', 'test@', 'admin@', 'foo@', 'bar@', 'noreply@',
        ]
        if any(e in match_lower for e in example_emails):
            return True

        placeholders = ['example', 'your_', 'changeme', 'password123', 'xxx', '***', 'placeholder', 'dummy', 'test', 'sample', 'demo', 'fake', 'todo', 'fixme', 'foobar', 'asdfg', 'qwerty']
        if any(p in match_lower for p in placeholders):
            return True
        if any(d in match_lower for d in ['example.com', 'example.org', 'test.com', 'localhost']):
            return True
        if len(set(match.replace('-', '').replace('_', ''))) <= 2:
            return True
        return False

    def scan_high_risk_files(self, repo_path: str) -> list[Finding]:
        findings = []
        print("Checking for high-risk files...")
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.config['ignore_paths']]
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    rel_path = os.path.relpath(file_path, repo_path)
                except ValueError:
                    continue  # Skip Windows reserved names
                is_high_risk, severity = self._is_high_risk_file(rel_path)
                if is_high_risk:
                    findings.append(Finding(
                        category='high_risk_file',
                        severity=severity,
                        source='file_check',
                        file=rel_path,
                        line=None,
                        description='High-risk file detected',
                        match=file,
                        verified=None
                    ))
        return findings

    def scan_secrets_trufflehog(self, repo_path: str) -> list[Finding]:
        findings = []
        try:
            subprocess.run(['trufflehog', '--version'], capture_output=True, check=True)
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            print("TruffleHog not available")
            return findings

        is_git_repo = (Path(repo_path) / '.git').exists()
        if is_git_repo and self.scan_history:
            print("Scanning git history with TruffleHog...")
            # Convert to proper file URI (works on Windows and Unix)
            file_uri = Path(repo_path).resolve().as_uri()
            cmd = ['trufflehog', 'git', file_uri, '--json', '--no-update']
        else:
            print("Scanning filesystem with TruffleHog...")
            cmd = ['trufflehog', 'filesystem', repo_path, '--json', '--no-update']

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                try:
                    secret = json.loads(line)
                    source_meta = secret.get('SourceMetadata', {}).get('Data', {})
                    if 'Git' in source_meta:
                        git_data = source_meta['Git']
                        file_path = git_data.get('file', 'unknown')
                        line_num = git_data.get('line')
                        commit = git_data.get('commit')
                        in_history = True
                    else:
                        fs_data = source_meta.get('Filesystem', {})
                        file_path = fs_data.get('file', 'unknown')
                        line_num = fs_data.get('line')
                        commit = None
                        in_history = False

                    verified = secret.get('Verified', False)
                    raw = secret.get('Raw', '')
                    if self._is_likely_false_positive(raw):
                        continue

                    findings.append(Finding(
                        category='secret',
                        severity='critical' if verified else 'high',
                        source='trufflehog',
                        file=file_path,
                        line=line_num,
                        description=secret.get('DetectorName', 'unknown'),
                        match=self._redact(raw),
                        verified=verified,
                        in_history=in_history,
                        commit=commit
                    ))
                except json.JSONDecodeError:
                    continue
        except subprocess.TimeoutExpired:
            print("TruffleHog timed out")
        except Exception as e:
            print(f"TruffleHog error: {e}")
        return findings

    def scan_secrets_gitleaks(self, repo_path: str) -> list[Finding]:
        findings = []
        try:
            subprocess.run(['gitleaks', 'version'], capture_output=True, check=True)
        except (subprocess.SubprocessError, FileNotFoundError, OSError):
            return findings

        print("Scanning with Gitleaks...")
        is_git_repo = (Path(repo_path) / '.git').exists()

        # Use temp file for report (Windows doesn't support /dev/stdout)
        report_path = os.path.join(tempfile.gettempdir(), f'gitleaks_{os.getpid()}.json')

        cmd = ['gitleaks', 'detect', '--source', repo_path, '--report-format', 'json', '--report-path', report_path]
        if not is_git_repo or not self.scan_history:
            cmd.append('--no-git')

        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=600)
            if os.path.exists(report_path):
                with open(report_path, 'r') as f:
                    content = f.read()
                if content:
                    try:
                        secrets = json.loads(content)
                        for secret in secrets:
                            raw = secret.get('Secret', '')
                            if self._is_likely_false_positive(raw):
                                continue
                            findings.append(Finding(
                                category='secret',
                                severity='high',
                                source='gitleaks',
                                file=secret.get('File', 'unknown'),
                                line=secret.get('StartLine'),
                                description=secret.get('RuleID', 'unknown'),
                                match=self._redact(raw),
                                verified=None,
                                commit=secret.get('Commit')
                            ))
                    except json.JSONDecodeError:
                        pass
        except:
            pass
        finally:
            if os.path.exists(report_path):
                os.remove(report_path)
        return findings

    def scan_builtin_patterns(self, repo_path: str) -> list[Finding]:
        findings = []
        print("Scanning with built-in patterns...")
        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.config['ignore_paths']]
            for file in files:
                file_path = os.path.join(root, file)
                if self._should_skip_path(file_path):
                    continue
                try:
                    if file.endswith('.ipynb'):
                        content = self._extract_notebook_content(file_path)
                    else:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                    if len(content) > 2_000_000:
                        continue
                    rel_path = os.path.relpath(file_path, repo_path)
                    for pattern in self.builtin_patterns:
                        for match in pattern['compiled'].finditer(content):
                            matched_text = match.group(0)
                            if pattern.get('exclude_values'):
                                if any(ex in matched_text.lower() for ex in pattern['exclude_values']):
                                    continue
                            if self._is_likely_false_positive(matched_text):
                                continue
                            line_num = content[:match.start()].count('\n') + 1
                            findings.append(Finding(
                                category='secret',
                                severity=pattern['severity'],
                                source='builtin',
                                file=rel_path,
                                line=line_num,
                                description=pattern['description'],
                                match=self._redact(matched_text),
                                verified=None
                            ))
                except (IOError, OSError, UnicodeDecodeError):
                    continue
        return findings

    def _extract_notebook_content(self, notebook_path: str) -> str:
        try:
            with open(notebook_path, 'r', encoding='utf-8') as f:
                nb = json.load(f)
            parts = []
            for cell in nb.get('cells', []):
                source = cell.get('source', [])
                if isinstance(source, list):
                    parts.append(''.join(source))
                else:
                    parts.append(source)
                for output in cell.get('outputs', []):
                    if 'text' in output:
                        text = output['text']
                        parts.append(''.join(text) if isinstance(text, list) else text)
            return '\n'.join(parts)
        except:
            return ""

    def scan_pii_presidio(self, repo_path: str) -> list[Finding]:
        findings = []
        if not PRESIDIO_AVAILABLE:
            return findings
        print("Scanning for PII...")
        entities = self.config.get('pii_entities', [])
        threshold = self.config.get('pii_confidence_threshold', 0.75)

        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.config['ignore_paths']]
            for file in files:
                file_path = os.path.join(root, file)
                if self._should_skip_path(file_path):
                    continue
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    if len(content) > 1_000_000:
                        continue
                    results = self.analyzer.analyze(text=content, entities=entities, language='en')
                    for result in results:
                        if result.score < threshold:
                            continue
                        matched = content[result.start:result.end]
                        if self._is_likely_false_positive(matched):
                            continue
                        severity = 'high' if result.entity_type in ['US_SSN', 'CREDIT_CARD'] else 'medium'
                        findings.append(Finding(
                            category='pii',
                            severity=severity,
                            source='presidio',
                            file=os.path.relpath(file_path, repo_path),
                            line=content[:result.start].count('\n') + 1,
                            description=f"{result.entity_type} ({result.score:.0%})",
                            match=self._redact(matched),
                            verified=None
                        ))
                except:
                    continue
        return findings

    def scan_company_patterns(self, repo_path: str) -> list:
        """Scan for company-specific patterns defined in config."""
        findings = []
        company_patterns = self.config.get('company_patterns', [])
        if not company_patterns:
            return findings

        print("Scanning for company patterns...")
        compiled_patterns = []
        for p in company_patterns:
            try:
                compiled_patterns.append({
                    **p,
                    'compiled': re.compile(p['regex'], re.IGNORECASE)
                })
            except re.error:
                continue

        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.config['ignore_paths']]
            for file in files:
                file_path = os.path.join(root, file)
                if self._should_skip_path(file_path):
                    continue
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    if len(content) > 2_000_000:
                        continue
                    rel_path = os.path.relpath(file_path, repo_path)
                    for pattern in compiled_patterns:
                        for match in pattern['compiled'].finditer(content):
                            matched_text = match.group(0)
                            if self._is_likely_false_positive(matched_text):
                                continue
                            line_num = content[:match.start()].count('\n') + 1
                            findings.append(Finding(
                                category='company_data',
                                severity=pattern.get('severity', 'high'),
                                source='custom',
                                file=rel_path,
                                line=line_num,
                                description=pattern.get('description', pattern['name']),
                                match=self._redact(matched_text),
                                verified=None
                            ))
                except (IOError, OSError, ValueError):
                    continue
        return findings

    def scan(self, repo_path: str) -> ScanReport:
        start_time = datetime.now()
        print(f"\n{'='*60}")
        print(f"Repo Safety Scanner v2")
        print(f"{'='*60}")
        print(f"Scanning: {repo_path}")
        print(f"Git history: {'ON' if self.scan_history else 'OFF'}")
        print(f"{'='*60}\n")

        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in self.config['ignore_paths']]
            for f in files:
                try:
                    self.file_list.append(os.path.relpath(os.path.join(root, f), repo_path))
                except ValueError:
                    # Skip files with invalid paths (e.g., Windows reserved names like NUL)
                    pass

        self.findings = []
        self.findings.extend(self.scan_high_risk_files(repo_path))
        self.findings.extend(self.scan_secrets_trufflehog(repo_path))
        self.findings.extend(self.scan_secrets_gitleaks(repo_path))
        self.findings.extend(self.scan_builtin_patterns(repo_path))
        self.findings.extend(self.scan_pii_presidio(repo_path))
        self.findings.extend(self.scan_company_patterns(repo_path))

        # Dedupe
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.file, f.line, f.category, f.description[:50])
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()

        by_category = defaultdict(int)
        by_severity = defaultdict(int)
        for f in self.findings:
            by_category[f.category] += 1
            by_severity[f.severity] += 1

        critical = by_severity.get('critical', 0)
        high = by_severity.get('high', 0)
        safe = critical == 0 and high == 0

        if safe:
            summary = "SAFE TO SHARE - No critical or high severity issues found."
        else:
            parts = []
            if critical > 0:
                parts.append(f"{critical} CRITICAL")
            if high > 0:
                parts.append(f"{high} HIGH")
            summary = f"NOT SAFE TO SHARE - Found: {', '.join(parts)}"


        return ScanReport(
            repo_path=repo_path,
            scan_time=start_time.isoformat(),
            duration_seconds=duration,
            total_findings=len(self.findings),
            findings_by_category=dict(by_category),
            findings_by_severity=dict(by_severity),
            findings=[asdict(f) for f in self.findings],
            safe_to_share=safe,
            summary=summary,
            scan_coverage={'files_scanned': len(self.file_list), 'git_history': self.scan_history}
        )


def print_report(report: ScanReport, verbose: bool = False):
    print(f"\n{'='*60}")
    print(f"SCAN RESULTS")
    print(f"{'='*60}\n")
    print(f"{report.summary}\n")

    print(f"Statistics:")
    print(f"   Total findings: {report.total_findings}")
    print(f"   Duration: {report.duration_seconds:.1f}s\n")

    if report.findings_by_severity:
        print(f"By Severity:")
        for sev in ['critical', 'high', 'medium', 'low']:
            count = report.findings_by_severity.get(sev, 0)
            if count > 0:
                print(f"   {sev.upper()}: {count}")
        print()

    if verbose and report.findings:
        print(f"{'='*60}")
        print(f"DETAILED FINDINGS")
        print(f"{'='*60}")
        for sev in ['critical', 'high', 'medium', 'low']:
            items = [f for f in report.findings if f['severity'] == sev]
            if not items:
                continue
            print(f"\n{sev.upper()} ({len(items)})")
            print('-' * 40)
            for f in items[:20]:
                print(f"  {f['file']}:{f['line'] or '?'}")
                print(f"    {f['description']}")
                print(f"    Match: {f['match']}")


def main():
    parser = argparse.ArgumentParser(description='Repo Safety Scanner v2')
    parser.add_argument('repo_path', help='Repository path to scan')
    parser.add_argument('-c', '--config', help='Config YAML file')
    parser.add_argument('-o', '--output', help='Output JSON file')
    parser.add_argument('-v', '--verbose', action='store_true')
    parser.add_argument('--json', action='store_true', help='JSON output only')
    parser.add_argument('--no-history', action='store_true', help='Skip git history')
    parser.add_argument('-r', '--remediate', action='store_true', help='Auto-remediate findings')
    parser.add_argument('--auto-push', action='store_true', help='Auto push after remediation')
    parser.add_argument('--no-wipe-history', action='store_true', help='Skip history wipe in remediation')
    parser.add_argument('--llm-review', action='store_true', help='Use Azure Claude to analyze findings')
    parser.add_argument('--save-review-prompt', metavar='FILE', help='Save LLM review prompt to file (without calling API)')

    args = parser.parse_args()
    repo_path = os.path.abspath(args.repo_path)

    if not os.path.isdir(repo_path):
        print(f"Error: {repo_path} is not a directory", file=sys.stderr)
        sys.exit(2)

    try:
        scanner = RepoSafetyScanner(
            config_path=args.config,
            scan_history=not args.no_history
        )
        report = scanner.scan(repo_path)

        if args.json:
            print(json.dumps(asdict(report), indent=2))
        else:
            print_report(report, verbose=args.verbose)

        if args.output:
            with open(args.output, 'w') as f:
                json.dump(asdict(report), f, indent=2)
            print(f"\nReport saved: {args.output}")

        # LLM analysis options
        if args.save_review_prompt:
            analyzer = LLMAnalyzer()
            prompt = analyzer.generate_review_prompt(report)
            with open(args.save_review_prompt, 'w', encoding='utf-8') as f:
                f.write(prompt)
            print(f"\nReview prompt saved: {args.save_review_prompt}")

        if args.llm_review and report.findings:
            print("\nAnalyzing findings with Azure Claude...")
            analyzer = LLMAnalyzer()
            analysis = analyzer.analyze(report)
            print(f"\n{'='*60}")
            print("LLM ANALYSIS")
            print(f"{'='*60}\n")
            print(analysis)

        if args.remediate and report.findings:
            remediator = Remediator(verbose=args.verbose)
            remediator.remediate(report, wipe_history=not args.no_wipe_history, auto_push=args.auto_push)

        sys.exit(0 if report.safe_to_share else 1)

    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(2)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == '__main__':
    main()
