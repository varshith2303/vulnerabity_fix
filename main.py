import asyncio
import logging
import os
import pathlib
from dotenv import load_dotenv

# Load .env BEFORE importing config so os.getenv picks up the values
load_dotenv()

from devsecops_system.orchestrator.orchestrator_agent import OrchestratorAgent
from devsecops_system.config import LOG_FORMAT, LOG_LEVEL

# Configure logging
logging.basicConfig(level=LOG_LEVEL, format=LOG_FORMAT)
log = logging.getLogger("Main")

# ---------------------------------------------------------------------------
# Helper – inject GitHub token into a bare HTTPS GitHub URL
# ---------------------------------------------------------------------------
def _inject_token(url: str, token: str | None) -> str:
    """Return url with the GitHub token embedded, if token is provided."""
    if token and url.startswith("https://github.com/"):
        return url.replace("https://github.com/", f"https://{token}@github.com/", 1)
    return url


# ---------------------------------------------------------------------------
# Load issues from an Excel file
# ---------------------------------------------------------------------------

# Mapping from the user's Excel column headers → internal field names.
# Keys are lower-cased / stripped versions of what appears in the sheet.
COLUMN_ALIASES: dict[str, str] = {
    # Canonical names (already correct)
    "issue_id":    "issue_id",
    "issue_type":  "issue_type",
    "severity":    "severity",
    "repo_url":    "repo_url",
    "description": "description",
    # User's actual column names
    "id":          "issue_id",
    "repo name":   "repo_url",
    "issue name":  "description",   # will be combined with file path + line number
    "file path":   "file_path",
    "line number": "line_number",
    "line no":     "line_number",
    "line":        "line_number",
    "issue type":  "issue_type",
    "tool":        "issue_type",
}

# Columns that MUST be present after alias resolution
REQUIRED_INTERNAL = {"issue_id", "repo_url", "description", "severity"}


def load_issues_from_excel(excel_path: str, github_token: str | None) -> list[dict]:
    """Read issues from *excel_path* and return them as a list of dicts.

    Accepts two column naming styles (case-insensitive):

    **Style A – canonical names:**
        issue_id | issue_type | severity | repo_url | description

    **Style B – user-friendly names (as seen in the screenshot):**
        ID | Repo Name | Issue Name | Severity | File Path | Line Number
        and optionally: Issue Type   (defaults to "checkmarx" if absent)

    The *repo_url* column may contain any GitHub HTTPS URL; if a
    *github_token* is set the token is injected automatically.
    """
    try:
        import pandas as pd
    except ImportError:
        raise ImportError(
            "pandas is required to load issues from Excel. "
            "Install it with:  pip install pandas openpyxl"
        )

    path = pathlib.Path(excel_path)
    if not path.exists():
        raise FileNotFoundError(f"Issues Excel file not found: {path.resolve()}")

    df = pd.read_excel(path, engine="openpyxl")

    # Normalise column names (strip whitespace, lower-case) then apply aliases
    df.columns = [COLUMN_ALIASES.get(c.strip().lower(), c.strip().lower()) for c in df.columns]

    # Validate required columns are present after aliasing
    missing = REQUIRED_INTERNAL - set(df.columns)
    if missing:
        raise ValueError(
            f"Excel file is missing required column(s): {missing}. "
            f"Found columns (after alias mapping): {list(df.columns)}\n"
            f"Expected either the canonical names {REQUIRED_INTERNAL} "
            f"or the friendly names: ID | Repo Name | Issue Name | Severity "
            f"| File Path | Line Number | (optional) Issue Type"
        )

    issues = []
    for idx, row in df.iterrows():
        repo_url = str(row["repo_url"]).strip()

        # Build a rich description from Issue Name + File Path + Line Number
        base_description = str(row["description"]).strip()
        file_path   = str(row.get("file_path", "")).strip()
        line_number = str(row.get("line_number", "")).strip()

        if file_path and file_path.lower() not in ("nan", "none", ""):
            base_description += f" — File: {file_path}"
        if line_number and line_number.lower() not in ("nan", "none", ""):
            base_description += f" at line {line_number}."

        # issue_type: use column value if present, else default to "checkmarx"
        if "issue_type" in df.columns:
            issue_type = str(row["issue_type"]).strip()
            if issue_type.lower() in ("nan", "none", ""):
                issue_type = "checkmarx"
        else:
            issue_type = "checkmarx"

        issue = {
            "issue_id":    str(row["issue_id"]).strip(),
            "issue_type":  issue_type,
            "severity":    str(row["severity"]).strip(),
            "repo_url":    _inject_token(repo_url, github_token),
            "description": base_description,
        }
        issues.append(issue)

    log.info("Loaded %d issue(s) from %s", len(issues), path.resolve())
    return issues


async def main():
    log.info("Starting DevSecOps Autonomous Remediation System")

    # Load token from environment (Security best practice)
    github_token = os.getenv("GITHUB_TOKEN")

    # ------------------------------------------------------------------
    # Load issues from Excel file
    # Set ISSUES_EXCEL_PATH in .env or environment to point at your file.
    # Defaults to  issues.xlsx  sitting next to main.py.
    # ------------------------------------------------------------------
    excel_path = os.getenv(
        "ISSUES_EXCEL_PATH",
        str(pathlib.Path(__file__).parent / "issues.xlsx"),
    )

    try:
        issues = load_issues_from_excel(excel_path, github_token)
    except FileNotFoundError:
        log.warning(
            "Excel file not found at '%s'. Falling back to built-in mock issues.",
            excel_path,
        )
        # ---- Fallback mock data (kept for local dev without an Excel file) ----
        BASE_REPO = "https://github.com/VankudothPraveen/vulnerability-testing-3.git"
        vulnerability_repo = _inject_token(BASE_REPO, github_token)
        issues = [
            {
                "issue_id": "VULN-007",
                "issue_type": "checkmarx",
                "severity": "high",
                "repo_url": vulnerability_repo,
                "description": (
                    "Path Traversal vulnerability in FileDownloadController.java at line 19. "
                    "User-controlled file paths are not properly sanitized, allowing attackers "
                    "to access arbitrary files on the server."
                ),
            },
            {
                "issue_id": "VULN-008",
                "issue_type": "checkmarx",
                "severity": "critical",
                "repo_url": vulnerability_repo,
                "description": (
                    "Hardcoded cryptographic secret (JWT token) found in "
                    "SecurityConfiguration.java at line 9. "
                    "Storing secrets in source code can lead to token compromise and unauthorized access."
                ),
            },
            {
                "issue_id": "VULN-009",
                "issue_type": "nexus",
                "severity": "critical",
                "repo_url": vulnerability_repo,
                "description": (
                    "Vulnerable dependency Apache Commons FileUpload 1.3.1 detected in pom.xml at line 48. "
                    "This version is affected by known Remote Code Execution (RCE) vulnerabilities. "
                    "Upgrade to a secure version immediately."
                ),
            },
        ]

    # Instantiate orchestrator and run directly (no ADK runner needed)
    orchestrator = OrchestratorAgent(name="orchestrator_agent")
    try:
        result = await orchestrator.execute(issues)
        log.info(f"Pipeline finished. Status: {result.get('status')}")
    except asyncio.CancelledError:
        log.error(
            "Pipeline cancelled — Gemini API connection was dropped or timed out. "
            "Check your network and retry."
        )
    except Exception as exc:
        log.exception(f"Pipeline failed with unexpected error: {exc}")

if __name__ == "__main__":
    asyncio.run(main())

