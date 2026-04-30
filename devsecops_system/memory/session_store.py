"""
In-memory session store for tracking state per issue during the remediation pipeline.
"""
from typing import Any, Dict

class SessionStore:
    def __init__(self):
        # Maps issue_id -> state dict
        self._store: Dict[str, Dict[str, Any]] = {}

    def init_issue(self, issue_id: str):
        self._store[issue_id] = {
            "history": [],
            "issues": [],
            "build_retry_count": 0,
            "analysis_retry_count": 0,
            "final_status": "in_progress",
            "before_code": {},
            "after_code": {}
        }

    def set(self, issue_id: str, key: str, value: Any):
        if issue_id not in self._store:
            self.init_issue(issue_id)
        self._store[issue_id][key] = value

    def get(self, issue_id: str, key: str) -> Any:
        return self._store.get(issue_id, {}).get(key)
        
    def append_history(self, issue_id: str, event: dict):
        if issue_id not in self._store:
            self.init_issue(issue_id)
        self._store[issue_id]["history"].append(event)
        
    def get_all(self, issue_id: str) -> dict:
        return self._store.get(issue_id, {})
        
    def get_session_summary(self, issue_id: str) -> dict:
        state = self.get_all(issue_id)
        return {
            "issue_id": issue_id,
            "status": state.get("final_status", "unknown"),
            "build_retries": state.get("build_retry_count", 0),
            "analysis_retries": state.get("analysis_retry_count", 0),
            "branch": state.get("current_branch", ""),
            "dependency_changes": state.get("dependency_changes", []),
            "analysis_results": state.get("analysis_results", {}),
            "history_len": len(state.get("history", []))
        }
