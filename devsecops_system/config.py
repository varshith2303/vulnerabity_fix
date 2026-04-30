"""
Central configuration for the DevSecOps Remediation System.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ── Gemini / ADK ─────────────────────────────────────────────────────────────
GOOGLE_API_KEY: str = os.getenv("GOOGLE_API_KEY", "mock-default-if-not-set")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

# ── Orchestrator ──────────────────────────────────────────────────────────────
MAX_RETRIES: int = 3
MAX_ANALYSIS_RETRIES: int = 3

# ── Workspace ─────────────────────────────────────────────────────────────────
BASE_DIR: Path = Path(__file__).parent.parent
WORKSPACE_REPOS_DIR: Path = BASE_DIR / "workspace_repos"
REPORTS_DIR: Path = BASE_DIR / "reports"
DEMO_JAVA_PROJECT_DIR: Path = BASE_DIR / "demo_java_project"

WORKSPACE_REPOS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

# ── Build ─────────────────────────────────────────────────────────────────────
MAVEN_BUILD_CMD: list[str] = [
    "docker", "run", "--rm",
    "-v", '"${PWD}:/app"',
    "-v", '"${HOME}\\.m2:/root/.m2"',
    "-w", "/app",
    "maven:3.9.6-eclipse-temurin-17",
    "mvn", "clean", "install",
    '"-DskipTests"',
    '"-Dspring-boot.repackage.skip=true"'
]
BUILD_TIMEOUT_SECONDS: int = 300  # 5 minutes per build

# ── Logging ───────────────────────────────────────────────────────────────────
LOG_FORMAT: str = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
