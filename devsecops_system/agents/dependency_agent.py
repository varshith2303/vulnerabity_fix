import re
from google.adk.agents import LlmAgent
from google import genai
from ..config import GEMINI_MODEL
from ..tools.nvd_mock import get_safe_version

def read_pom_xml(repo_path: str) -> str:
    """Read and return the content of pom.xml from the given repo path."""
    from pathlib import Path
    pom_path = Path(repo_path) / "pom.xml"
    if not pom_path.exists():
        return "Error: pom.xml not found."
    return pom_path.read_text(encoding="utf-8")

def update_dependency_version(repo_path: str, artifact_id: str, new_version: str) -> str:
    """Updates a dependency version in pom.xml. Returns a status message."""
    from pathlib import Path
    pom_path = Path(repo_path) / "pom.xml"
    if not pom_path.exists():
        return "Error: pom.xml not found."

    content = pom_path.read_text(encoding="utf-8")

    pattern = rf"(<artifactId>\s*{artifact_id}\s*</artifactId>\s*<version>\s*)([0-9A-Za-z.\-]+)(\s*</version>)"

    def repl(m):
        return m.group(1) + new_version + m.group(3)

    new_content, count = re.subn(pattern, repl, content)

    if count == 0:
        return (
            f"Warning: Could not find artifactId '{artifact_id}' with a literal "
            "version tag to update."
        )

    pom_path.write_text(new_content, encoding="utf-8")
    return f"Success: Updated '{artifact_id}' to version {new_version}."


dependency_agent = LlmAgent(
    name="dependency_agent",
    model=GEMINI_MODEL,
    generate_content_config=genai.types.GenerateContentConfig(temperature=0.0),
    instruction="""
    You are a DevSecOps Dependency Fix Expert.
    Your job is to fix a vulnerable dependency in a Java Maven project.

    Current task context (injected by the Orchestrator):
    - Repository path : {repo_path}
    - Vulnerability   : {description}
    - NVD safe versions (JSON): {nvd_data}
    - Previous fix context     : {previous_changes_context}

    Steps:
    1. Call read_pom_xml(repo_path="{repo_path}") to see the current dependencies.
    2. Identify the vulnerable artifactId from the description above.
     3. Read previous_changes_context and avoid repeating the same ineffective update.
     4. Use the NVD data or call get_safe_version to find the correct safe version.
     5. Call update_dependency_version(repo_path="{repo_path}", artifact_id="<id>", new_version="<ver>")
       to patch the pom.xml.

     Use previous_changes_context to preserve good edits and only adjust what remains vulnerable.

    If the patch succeeds, output exactly: "Dependency successfully patched."
    If you encounter an error, briefly state what went wrong.
    """,
    tools=[read_pom_xml, update_dependency_version, get_safe_version],
)
