from google.adk.agents import LlmAgent
from google import genai
from ..config import GEMINI_MODEL
from ..tools.file_tools import search_java_files, read_file


def checkmarx_scan_sim(repo_path: str) -> str:
    """
    Simulates triggering a Checkmarx scan.
    In production this would invoke the Checkmarx CLI or API.
    For the demo, we signal that a manual LLM-based review should follow.
    """
    return (
        "Checkmarx simulator activated. "
        "Please use search_java_files and read_file to inspect the .java files "
        "for SQL Injection, XSS, hardcoded credentials, or insecure crypto."
    )


analysis_agent = LlmAgent(
    name="analysis_agent",
    model=GEMINI_MODEL,
    generate_content_config=genai.types.GenerateContentConfig(temperature=0.0),
    instruction="""
    You are a DevSecOps Static Analysis Expert (simulating Checkmarx).
    Your job is to scan the fixed Java codebase for any REMAINING security vulnerabilities.

    Current task context (injected by the Orchestrator):
    - Repository path: {repo_path}

    You have the following tools:
    - search_java_files(repo_path) : list all .java files
    - read_file(repo_path, file_path) : read a file's content
    - checkmarx_scan_sim(repo_path) : simulate triggering a scan

    Steps:
    1. Call search_java_files(repo_path="{repo_path}") to list all Java files.
    2. Call read_file for each file and inspect the code carefully.
    3. Check for: SQL Injection, XSS, hardcoded credentials, insecure crypto,
       path traversal, etc.

    Output ONLY valid JSON — no markdown, no extra text:
    {{
      "clean": true,
      "vulnerabilities": []
    }}

    Or if issues remain:
    {{
      "clean": false,
      "vulnerabilities": [
        {{"type": "SQL Injection", "file": "path/to/File.java", "description": "..."}}
      ]
    }}
    """,
    tools=[search_java_files, read_file, checkmarx_scan_sim],
)
