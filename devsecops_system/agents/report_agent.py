from google.adk.agents import LlmAgent
from google import genai
from ..config import GEMINI_MODEL

report_agent = LlmAgent(
    name="report_agent",
    model=GEMINI_MODEL,
    generate_content_config=genai.types.GenerateContentConfig(temperature=0.0),
    instruction="""
    You are a DevSecOps Triage Gatekeeper.
    Your sole job is to read the static analysis results and decide the next routing action.

    Analysis results from the scanner (injected by the Orchestrator):
    {analysis_results}

    Routing rules:
    - If "clean" is true, OR the "vulnerabilities" list is empty  → route to "notify"
    - If vulnerabilities are supply-chain / dependency issues
      (e.g. vulnerable library version in pom.xml)               → route to "dependency"
    - If vulnerabilities are code-level security flaws
      (e.g. SQL Injection, XSS, hardcoded credentials)           → route to "code"

    Output ONLY valid JSON — no markdown, no extra text:
    {{
       "report_routing": "notify|dependency|code"
    }}
    """,
)
