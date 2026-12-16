"""AI Vulnerability Fix Assistant.

Finds vulnerable Python dependencies with pip-audit, picks the smallest
version that fixes every known vulnerability, asks an LLM to assess the
upgrade risk, runs the test suite in a clean virtual environment, and opens
a GitHub pull request. Changes that fail tests, or that the AI rates as
anything but low risk, are opened as draft PRs for a person to review.

Usage:
    python vuln_fixer.py              # fix and open PRs
    python vuln_fixer.py --dry-run    # report only, change nothing
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.version import Version

REQUIREMENTS = Path("requirements.txt")
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")


def run(cmd, check=True, **kwargs):
    """Run a command and return its result, printing it first."""
    print(f"$ {' '.join(cmd)}")
    return subprocess.run(cmd, check=check, text=True, capture_output=True, **kwargs)


# ---------- 1. Find vulnerabilities ----------

def audit():
    """Return pip-audit's findings for requirements.txt as a list of dependencies."""
    result = run(["pip-audit", "-r", str(REQUIREMENTS), "-f", "json"], check=False)
    data = json.loads(result.stdout)
    deps = data["dependencies"] if isinstance(data, dict) else data
    return [d for d in deps if d.get("vulns")]


def pick_fix_version(dep):
    """Smallest version that fixes every listed vulnerability, or None."""
    current = Version(dep["version"])
    needed = []
    for vuln in dep["vulns"]:
        fixes = sorted(Version(v) for v in vuln.get("fix_versions", []) if Version(v) > current)
        if not fixes:
            return None  # a vulnerability with no fix yet: leave it for a person
        needed.append(fixes[0])
    return str(max(needed))


# ---------- 2. Ask the AI to assess the change ----------

def assess_with_ai(dep, target):
    """Ask the LLM for a risk rating and a PR-ready explanation.

    The AI does not choose the version: that comes from the audit data, so a
    wrong answer from the model can't introduce a bad version.
    """
    fallback = {"risk": "unknown", "summary": "AI assessment unavailable.", "breaking_changes": ""}
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("  No ANTHROPIC_API_KEY set; skipping AI assessment.")
        return fallback

    import anthropic

    vulns = "\n".join(
        f"- {v['id']} ({', '.join(v.get('aliases', []))}): {v.get('description', '')[:400]}"
        for v in dep["vulns"]
    )
    prompt = f"""A Python project pins {dep['name']}=={dep['version']}.
We plan to upgrade it to {target} to fix these vulnerabilities:
{vulns}

Reply with JSON only, no other text, in this shape:
{{"risk": "low" | "medium" | "high",
  "summary": "2-3 sentences for a pull request: what the vulnerabilities allow and why the upgrade fixes them",
  "breaking_changes": "known breaking changes between these versions, or 'None known'"}}
Rate risk "low" only for a patch or minor upgrade with no known breaking changes."""

    try:
        client = anthropic.Anthropic()
        message = client.messages.create(
            model=MODEL, max_tokens=4000, messages=[{"role": "user", "content": prompt}]
        )
        # The reply can include thinking blocks before the answer: keep only text.
        text = "".join(block.text for block in message.content if block.type == "text")
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end == -1:
            raise ValueError("no JSON object in the model's reply")
        result = json.loads(text[start: end + 1])
        if result.get("risk") not in {"low", "medium", "high"}:
            raise ValueError(f"unexpected risk value: {result.get('risk')}")
        return result
    except Exception as err:  # model or parsing failure: never guess, send to a person
        print(f"  AI assessment failed ({err}); marking for human review.")
        return fallback


# ---------- 3. Apply the change and test it ----------

def is_pinned(name):
    """True if the package is pinned directly in requirements.txt."""
    pattern = re.compile(rf"^{re.escape(name)}\s*==", re.IGNORECASE | re.MULTILINE)
    return bool(pattern.search(REQUIREMENTS.read_text()))


def update_requirement(name, target):
    text = REQUIREMENTS.read_text()
    pattern = re.compile(rf"^({re.escape(name)})\s*==\s*[^\s#]+", re.IGNORECASE | re.MULTILINE)
    new_text, count = pattern.subn(rf"\g<1>=={target}", text)
    if count == 0:
        raise ValueError(f"{name} is not pinned with == in {REQUIREMENTS}")
    REQUIREMENTS.write_text(new_text)


def run_tests():
    """Install requirements into a fresh venv and run pytest. Returns (passed, output)."""
    with tempfile.TemporaryDirectory() as venv:
        run([sys.executable, "-m", "venv", venv])
        py = str(Path(venv) / ("Scripts" if os.name == "nt" else "bin") / "python")
        install = run([py, "-m", "pip", "install", "-q", "-r", str(REQUIREMENTS), "pytest"], check=False)
        if install.returncode != 0:
            return False, install.stderr[-2000:]
        tests = run([py, "-m", "pytest", "-q"], check=False)
        return tests.returncode == 0, (tests.stdout + tests.stderr)[-2000:]


# ---------- 4. Open the pull request ----------

def pr_body(dep, target, assessment, passed, test_output):
    vuln_lines = "\n".join(f"- {v['id']}" for v in dep["vulns"])
    decision = (
        "✅ Tests passed and risk is low: candidate for automatic merge."
        if passed and assessment["risk"] == "low"
        else "⚠️ Needs human review (tests failed or risk is not low)."
    )
    return f"""## Upgrade {dep['name']} {dep['version']} → {target}

**Vulnerabilities fixed**
{vuln_lines}

**AI summary**
{assessment['summary']}

**Breaking changes:** {assessment['breaking_changes']}
**AI risk rating:** {assessment['risk']}
**Tests:** {'passed' if passed else 'FAILED'}

{decision}

<details><summary>Test output</summary>

```
{test_output}
```
</details>

_Opened by vuln_fixer.py_
"""


def open_pr(dep, target, assessment, passed, test_output, base_branch):
    branch = f"vulnfix/{dep['name']}-{target}".lower()
    run(["git", "checkout", "-b", branch])
    run(["git", "add", str(REQUIREMENTS)])
    run(["git", "commit", "-m", f"Upgrade {dep['name']} to {target} to fix vulnerabilities"])
    run(["git", "push", "-u", "origin", branch])
    cmd = [
        "gh", "pr", "create",
        "--base", base_branch,
        "--title", f"Security: upgrade {dep['name']} to {target}",
        "--body", pr_body(dep, target, assessment, passed, test_output),
    ]
    if not (passed and assessment["risk"] == "low"):
        cmd.append("--draft")
    print(run(cmd).stdout.strip())
    run(["git", "checkout", base_branch])


# ---------- Main ----------

def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true", help="report only; change nothing")
    args = parser.parse_args()

    base_branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    findings = audit()
    if not findings:
        print("No vulnerable dependencies found.")
        return

    for dep in findings:
        print(f"\n== {dep['name']} {dep['version']}: {len(dep['vulns'])} vulnerabilities ==")
        if not is_pinned(dep["name"]):
            print("  Indirect dependency (not in requirements.txt); upgrading the package")
            print("  that pulls it in should fix it. Skipping.")
            continue
        target = pick_fix_version(dep)
        if target is None:
            print("  No fixed version available for every vulnerability; skipping.")
            continue
        assessment = assess_with_ai(dep, target)
        print(f"  Target {target} | AI risk: {assessment['risk']}")
        print(f"  {assessment['summary']}")
        if args.dry_run:
            continue

        original = REQUIREMENTS.read_text()
        update_requirement(dep["name"], target)
        passed, output = run_tests()
        print(f"  Tests {'passed' if passed else 'FAILED'}")
        open_pr(dep, target, assessment, passed, output, base_branch)
        REQUIREMENTS.write_text(original)  # base branch stays unchanged


if __name__ == "__main__":
    main()
