import asyncio
import logging
import os
from dotenv import load_dotenv

# Load .env BEFORE importing config so os.getenv picks up the values
load_dotenv()

from devsecops_system.orchestrator.orchestrator_agent import OrchestratorAgent
from devsecops_system.config import LOG_FORMAT, LOG_LEVEL, DEMO_JAVA_PROJECT_DIR

# Configure logging
logging.basicConfig(level=LOG_LEVEL, format=LOG_FORMAT)
log = logging.getLogger("Main")

async def main():
    log.info("Starting DevSecOps Autonomous Remediation System")

    demo_repo_url = str(DEMO_JAVA_PROJECT_DIR.absolute())

    # Load token from environment (Security best practice)
    github_token = os.getenv("GITHUB_TOKEN")

    # Construct the GitHub URL with token if available
    BASE_REPO = "https://github.com/VankudothPraveen/vulnerability-testing-3.git"
    if github_token:
        vulnerability_repo = f"https://{github_token}@github.com/VankudothPraveen/vulnerability-testing-3.git"
    else:
        vulnerability_repo = BASE_REPO

    # Mock input from Rally
    mock_issues = [
    {
        "issue_id": "VULN-007",
        "issue_type": "checkmarx",
        "severity": "high",
        "repo_url": vulnerability_repo,
        "description": (
            "Path Traversal vulnerability in FileDownloadController.java at line 19. "
            "User-controlled file paths are not properly sanitized, allowing attackers "
            "to access arbitrary files on the server."
        )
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
        )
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
        )
    }
]



    # Instantiate orchestrator and run directly (no ADK runner needed)
    orchestrator = OrchestratorAgent(name="orchestrator_agent")
    try:
        result = await orchestrator.execute(mock_issues)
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
