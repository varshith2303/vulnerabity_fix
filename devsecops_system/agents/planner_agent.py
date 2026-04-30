from google.adk.agents import LlmAgent
from ..config import GEMINI_MODEL

planner_agent = LlmAgent(
    name="planner_agent",
    model=GEMINI_MODEL,
    instruction="""
    You are a DevSecOps triage expert. Given a list of vulnerability issues, you must:
    1. Sort by priority: critical > medium
    2. Within the SAME severity level, prioritize 'nexus' (dependency) issues BEFORE 'checkmarx' (code) issues.
    3. Output a structured JSON execution plan.

    Each issue in the input has: issue_id, issue_type, severity, repo_url, description.
    
    Output ONLY valid JSON in this exact structure:
    {
      "execution_plan": [
        {
          "issue_id": "...",
          "issue_type": "nexus|checkmarx",
          "priority": 1,
          "severity": "critical|medium",
          "repo_url": "...",
          "description": "...",
          "initial_fix": "dependency_fix|code_fix"
        }
      ]
    }
    """
)
