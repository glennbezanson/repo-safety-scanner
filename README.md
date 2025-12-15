# 🔐 Repo Safety Scanner

![Python](https://img.shields.io/badge/python-3.10+-blue?logo=python&logoColor=white) ![License](https://img.shields.io/badge/license-MIT-green) ![Security](https://img.shields.io/badge/security-scanner-red?logo=shieldsdotio) ![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

**Never accidentally expose secrets, API keys, or personal data again.** This comprehensive scanner combines the power of TruffleHog, Gitleaks, and Presidio to catch sensitive data before your code goes public—with auto-remediation built in.

---

## ✨ Features

- 🔑 **800+ Secret Types** — AWS, Azure, GCP, OpenAI, Stripe, and more via TruffleHog
- ⚡ **Lightning Fast** — Entropy-based detection powered by Gitleaks
- 🧠 **NLP-Powered PII Detection** — Emails, SSNs, credit cards via Presidio
- 📁 **High-Risk File Alerts** — `.env`, private keys, DB dumps, terraform state
- 🏢 **Custom Company Patterns** — Define org-specific tenant IDs & secrets
- 🛠️ **Auto-Remediation** — Replace secrets, wipe git history, force push
- 🤖 **LLM Analysis** — Optional Azure Claude integration for intelligent findings review

---

## 🚀 Quick Start

```bash
# Clone and install
git clone https://github.com/glennbezanson/repo-safety-scanner.git
cd repo-safety-scanner
pip install pyyaml presidio-analyzer

# Run your first scan
python scanner.py /path/to/your/repo
```

> 💡 **Pro tip:** Install [TruffleHog](https://github.com/trufflesecurity/trufflehog) and [Gitleaks](https://github.com/gitleaks/gitleaks) for maximum detection coverage!

---

## 📖 Usage

```bash
# Basic scan with verbose output
python scanner.py -v /path/to/repo

# Use custom company patterns
python scanner.py -c config.yaml /path/to/repo

# Full remediation mode (replace secrets + wipe history)
python scanner.py -r --auto-push /path/to/repo

# Quick scan (skip git history)
python scanner.py --no-history /path/to/repo

# Save LLM review prompt (without calling API)
python scanner.py --save-review-prompt findings.txt /path/to/repo

# Use Azure Claude to analyze findings
python scanner.py --llm-review /path/to/repo
```

---

## 🎯 What It Catches

| Category | Examples |
|----------|----------|
| 🔴 **Secrets** | AWS keys, Azure tokens, database URIs, JWTs, private keys |
| 📂 **Risky Files** | `.env`, `credentials.json`, `.pem`, terraform state |
| 👤 **PII** | Emails, phone numbers, SSNs, credit cards |

---



---

## 🤖 LLM Analysis (Optional)

Use Claude to intelligently analyze your findings:

```bash
export AZURE_AI_ENDPOINT="https://your-resource.openai.azure.com"
export AZURE_AI_API_KEY="your-api-key"
export AZURE_AI_DEPLOYMENT="claude-opus-4-5"  # optional

python scanner.py --llm-review /path/to/repo
```

The LLM provides: executive summary, true/false positive analysis, prioritized remediation steps.

Use `--save-review-prompt FILE` to save the prompt without API call.

## 📊 Exit Codes

| Code | Meaning |
|------|---------|  
| `0` | ✅ Safe to share |
| `1` | 🚨 Critical/high findings detected |
| `2` | ❌ Error occurred |

---

<p align="center">
  <sub>Built with ❤️ for developers who care about security</sub>
</p>