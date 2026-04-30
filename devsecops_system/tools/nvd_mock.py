"""
Mock NVD/Advisory data for the Dependency Agent to look up safe versions.
"""
from typing import Optional, List, Dict

SAFE_VERSIONS: Dict[str, str] = {
    "log4j-core": "2.17.1",
    "log4j-api": "2.17.1",
    "spring-core": "5.3.27",
    "spring-webmvc": "5.3.27",
    "commons-text": "1.10.0",
    "jackson-databind": "2.14.2",
    "commons-collections": "3.2.2",
    "struts2-core": "6.3.0",
    "httpclient": "4.5.14"
}

def get_safe_version(artifact_id: str) -> Optional[str]:
    """Returns the safe version for a given artifact if known, else None."""
    return SAFE_VERSIONS.get(artifact_id)

def get_all_known_vulns() -> List[Dict]:
    """Returns a mock list of known vulnerabilities."""
    return [{"artifact": k, "safe_version": v} for k, v in SAFE_VERSIONS.items()]
