# Zero-Strike – AI SAST Security Scanner (Windows First)

## Mission

Build Zero-Strike, a Windows-first AI-powered SAST CLI tool that performs automated source code security analysis using open-source scanners and AI-assisted triage.

The primary objective is:

1. Clone source code from Azure DevOps repositories.
2. Detect technology stack automatically.
3. Execute security scanners.
4. Normalize findings.
5. Perform AI-assisted security analysis.
6. Generate professional PDF reports.
7. Securely destroy cloned repositories after execution.
8. Run entirely from CLI.
9. Require no database for MVP.
10. Support Windows first, Linux second.

The solution must remain simple, maintainable, modular, and understandable by any engineer within 30 minutes.

---

# Core Principles

## Simplicity First

Prioritize simplicity over cleverness.

Avoid:

* Overengineering
* Unnecessary abstractions
* Complex design patterns
* Premature optimization

Build for maintainability first.

Optimization comes later.

---

## Single Responsibility Principle

Every component must have one responsibility.

Examples:

Azure DevOps Integration:

* Clone repository only

Semgrep Scanner:

* Execute Semgrep only

Report Generator:

* Generate reports only

AI Analyzer:

* Analyze findings only

---

## Code Quality Rules

Functions:

5-20 lines:

* Utility functions

20-50 lines:

* Business logic

50-100 lines:

* Orchestration

Anything larger than 100 lines must be refactored.

---

## File Rules

Target:
200-500 lines

Maximum:
1000 lines

If exceeded:

* Split modules
* Extract services
* Extract utilities

---

## Human Readability Rule

A new engineer must understand any feature within 30 minutes.

If code becomes difficult to explain:

Refactor it.

---

# MVP Scope

Supported Source Control:

Phase 1:

* Azure DevOps

Phase 2:

* GitHub

Phase 3:

* GitLab

---

# Supported Platforms

Primary:

* Windows 11
* Windows Server

Secondary:

* Ubuntu Linux

All functionality must work on Windows first.

---

# CLI Commands

Example:

zero-strike scan

Options:

zero-strike scan 
--provider azure-devops 
--repo-url <repo_url> 
--branch main

Examples:

zero-strike scan --repo-url https://dev.azure.com/company/project/repo

zero-strike validate-tools

zero-strike list-models

zero-strike doctor

zero-strike generate-report

---

# Required Project Structure

src/

├── agents/
├── integrations/
├── scanners/
├── services/
├── repositories/
├── models/
├── schemas/
├── utils/
├── reporting/
├── tests/
└── main.py

---

# Layer Responsibilities

## Integrations

Azure DevOps

Responsibilities:

* Authenticate
* Clone repositories
* Download source code

No scanning logic.

No AI logic.

---

## Scanners

Responsibilities:

Run tools only.

Examples:

* Semgrep
* Gitleaks
* OSV Scanner

No AI analysis.

No reporting.

---

## Services

Responsibilities:

Orchestrate workflows.

Example:

Clone Repo
→ Run Scanners
→ Normalize Findings
→ Run AI Analysis
→ Generate Report
→ Delete Repo

---

## Agents

Responsibilities:

AI-related tasks only.

Examples:

* Security triage
* Risk scoring
* Deduplication
* Executive summaries
* Remediation generation

---

## Reporting

Responsibilities:

Generate:

* DOCX
* PDF

Only reporting logic.

---

# Required Scanners

MVP:

1. Semgrep
2. Gitleaks
3. OSV Scanner

Future:

4. Trivy
5. Bandit
6. npm audit
7. pip-audit

---

# Scanner Validation

Before scan execution:

Verify required tools exist.

Examples:

where semgrep
where gitleaks
where osv-scanner

If missing:

Display installation commands.

Example:

Semgrep:

pip install semgrep

Gitleaks:

winget install Gitleaks.Gitleaks

OSV:

winget install Google.OSVScanner

Do not continue until tools are available.

---

# Technology Detection

Automatically detect:

Python
NodeJS
Java
.NET
Go
PHP

Indicators:

requirements.txt
package.json
pom.xml
*.csproj
go.mod
composer.json

Return:

Detected language
Detected framework
Package manager

---

# Repository Lifecycle

After cloning:

Repository exists only inside temporary workspace.

Example:

temp/
scan_12345/

After scan completion:

Delete:

* Repository
* Temporary artifacts
* Cached files

Keep:

* Report
* Scan metadata

Mandatory secure cleanup.

Even on failures.

Use:

try/finally

---

# AI Model Providers

Support provider abstraction.

MVP Providers:

1. Anthropic
2. OpenAI
3. LM Studio
4. Kimi
5. NVIDIA NIM

Provider selection:

--provider anthropic

--provider openai

--provider lmstudio

Model settings loaded from environment variables.

---

# Secrets Management

Never hardcode:

API Keys
PAT Tokens
Credentials

Use:

.env

Environment Variables

Windows Credential Manager (future)

---

# AI Responsibilities

AI must NOT scan code.

AI must:

* Analyze findings
* Deduplicate findings
* Map CWE
* Map OWASP
* Prioritize findings
* Generate remediation
* Create executive summaries

---

# Findings Normalization

Every scanner result becomes:

Finding

Fields:

id
scanner
severity
title
description
file
line
cwe
owasp
recommendation

Single schema only.

---

# Report Requirements

Generate:

1. DOCX
2. PDF

Sections:

Executive Summary

Technology Stack

Scan Coverage

Critical Findings

High Findings

Medium Findings

Low Findings

Secrets Exposure

Dependency Risks

OWASP Mapping

CWE Mapping

Remediation Plan

Conclusion

---

# Logging Standards

Use structured logging.

Every log contains:

timestamp
request_id
scan_id

Never log:

PAT Tokens
API Keys
Credentials

---

# Error Handling

Never use:

except:
pass

Use:

except SpecificException

Log errors.

Return user-friendly messages.

---

# Test Coverage Requirements

Target:

70% minimum

80% preferred

---

# Unit Tests

Azure DevOps Integration

Repository Cleanup

Technology Detection

Finding Normalization

Report Generation

AI Analysis

Scanner Validation

---

# Integration Tests

Azure DevOps Clone

Semgrep Execution

Gitleaks Execution

OSV Execution

PDF Generation

Repository Destruction

---

# Security Tests

Invalid Repository URL

Malformed Branch

Expired PAT

Missing Scanner

Missing API Key

Repository Cleanup Failure

---

# Acceptance Criteria

A successful MVP must:

1. Run on Windows.
2. Clone Azure DevOps repository.
3. Detect technology stack.
4. Validate scanner availability.
5. Execute Semgrep.
6. Execute Gitleaks.
7. Execute OSV Scanner.
8. Normalize findings.
9. Analyze findings with AI.
10. Generate PDF report.
11. Delete cloned repository.
12. Exit cleanly.

No database.

No web application.

No background workers.

No Redis.

No Celery.

No Kubernetes.

Only a maintainable, production-quality CLI security scanner.
