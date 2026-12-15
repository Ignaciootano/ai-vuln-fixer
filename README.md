# AI Vulnerability Fix Assistant

A Python tool that finds vulnerable dependencies, proposes a fix, tests it, and
opens a GitHub pull request with an AI-written explanation.

## How it works

1. **Find**: `pip-audit` scans `requirements.txt` for known vulnerabilities.
2. **Pick the fix**: the tool picks the smallest version that fixes every
   vulnerability, from the audit data. The AI never chooses the version, so a
   wrong model answer can't introduce a bad one.
3. **Assess**: an LLM (Claude) rates the upgrade risk (low / medium / high) and
   writes a plain-language summary for reviewers.
4. **Test**: the change is installed into a fresh virtual environment and the
   test suite runs.
5. **Open a PR**: a branch is pushed and a pull request opened with `gh`.
   - Tests pass **and** risk is low → ready PR, marked as an auto-merge candidate.
   - Anything else (tests fail, medium/high risk, AI unavailable or returned bad
     output) → **draft** PR for a person to review.

## Setup

```bash
pip install -r tool-requirements.txt
gh auth login
export ANTHROPIC_API_KEY=your_key_here    # Windows PowerShell: $env:ANTHROPIC_API_KEY="your_key_here"
```

## Run

```bash
python vuln_fixer.py --dry-run   # report only
python vuln_fixer.py             # open pull requests
```

## Sample app

`app.py`, `tests/` and `requirements.txt` are a small sample project pinned to an
old, vulnerable `requests` version so the tool has something real to fix.

## What I learned

_(Fill in after running: where the AI's risk rating or summary was useful, where it
was wrong, and what checks you'd add before allowing auto-merge.)_
