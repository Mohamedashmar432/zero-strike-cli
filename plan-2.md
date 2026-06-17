# Architecture Modification – Configuration Management and Local Persistence

## Configuration Philosophy

Zero-Strike must be self-configurable from the CLI.

Users should not be required to repeatedly enter:

* LLM provider settings
* API keys
* Azure DevOps PATs
* Repository platform settings
* Default scan preferences
* Report preferences

The CLI must provide configuration commands that persist settings locally.

The goal is:

Configure Once → Scan Many Times

---

# Local Database

Use SQLite for MVP.

Reason:

* Zero external dependencies
* Cross-platform
* Works on Windows and Linux
* Simple backup and migration
* No server required

Database Location:

Windows:

%APPDATA%/ZeroStrike/zero_strike.db

Linux:

~/.config/zerostrike/zero_strike.db

Do not introduce:

* PostgreSQL
* MongoDB
* Redis
* MySQL

SQLite is sufficient for the CLI version.

---

# Configuration Storage

Store:

## LLM Providers

provider_name

Examples:

anthropic
openai
lmstudio
kimi
nvidia

Fields:

id
provider_name
api_key
base_url
model_name
is_default
created_at
updated_at

---

## Source Control Configurations

Store:

Azure DevOps

Fields:

id
platform
organization
project
pat_token
is_default
created_at

Future support:

github
gitlab

Same schema pattern.

---

## User Preferences

Store:

default_provider

default_report_format

default_output_directory

default_scan_timeout

default_branch

---

# Security Requirements

Sensitive values must never be stored as plaintext.

Examples:

Azure PAT

OpenAI API Key

Anthropic API Key

Kimi API Key

NVIDIA API Key

Encrypt before storing.

Recommended:

cryptography.fernet

Store encryption key locally.

Windows:

Use Windows Data Protection API (DPAPI) where possible.

Fallback:

Encrypted local key file.

Never log secrets.

Never print secrets.

Never expose secrets in exceptions.

---

# CLI Configuration Commands

Tool must expose:

zero-strike config

Interactive configuration menu.

Example:

1. Configure LLM Provider
2. Configure Azure DevOps
3. Configure GitHub
4. Configure Report Settings
5. View Current Configuration
6. Test Connections

---

# LLM Configuration Flow

Example:

zero-strike config llm

Select Provider:

1. Anthropic
2. OpenAI
3. LM Studio
4. Kimi
5. NVIDIA

After selection:

Enter API Key

Enter Model

Enter Base URL (optional)

Save configuration.

Validate configuration before saving.

Perform test API call.

Save only if validation succeeds.

---

# Azure DevOps Configuration Flow

Example:

zero-strike config azure

Enter Organization

Enter Project

Enter Personal Access Token

Test connection

If successful:

Save encrypted credentials.

---

# Scan Workflow Changes

Previous:

Scan command required all parameters.

New:

Scan command loads saved configuration automatically.

Example:

zero-strike scan

Flow:

1. Select Source Platform

   Azure DevOps
   GitHub (future)
   GitLab (future)

2. Load saved credentials

3. Show repositories available

4. User selects repository

5. User selects branch

6. Scan starts

---

# Repository Selection Workflow

Example:

Select Platform:

1. Azure DevOps

Available Repositories:

1. Portal
2. Backend
3. MobileAPI

Select Repository:

2

Available Branches:

main
develop
release

Select Branch:

main

Start Scan

---

# Tool Validation Workflow

Before every scan:

Verify:

Semgrep

Gitleaks

OSV Scanner

Git

Python

If missing:

Display exact installation commands.

Offer:

Install now? (Y/N)

For Windows:

Use winget when available.

Example:

winget install Gitleaks.Gitleaks

pip install semgrep

---

# Database Tables

llm_providers

source_control_configs

user_preferences

scan_history

reports

audit_logs

Keep schema simple.

No ORM abstraction layers beyond SQLAlchemy.

Avoid premature complexity.

---

# Scan History

Store lightweight metadata only.

Fields:

scan_id

repository

branch

scan_date

risk_score

report_path

status

Do NOT store cloned repositories.

Do NOT store source code.

---

# Repository Cleanup Rule

After scan completion:

Delete:

* Cloned repository
* Temporary files
* Scanner outputs

Retain:

* PDF report
* Scan metadata
* Risk summary

Repository destruction remains mandatory.

This rule cannot be disabled.

---

# Acceptance Criteria

A user should be able to:

1. Run zero-strike config
2. Configure Anthropic
3. Configure Azure DevOps
4. Save encrypted credentials
5. Run zero-strike scan
6. Select repository from Azure DevOps
7. Select branch
8. Execute scan
9. Generate report
10. Delete repository
11. View scan history

Without re-entering credentials.
