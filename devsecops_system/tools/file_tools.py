"""
File manipulation tools exposed to the ADK Code Fix Agent.
"""
import os
import re
from pathlib import Path
from typing import List, Dict

def search_java_files(repo_path: str) -> List[str]:
    """Recursively find all .java files under repo_path.
    Returns relative paths to the files."""
    base = Path(repo_path)
    if not base.exists():
        return []
        
    java_files = []
    for filepath in base.rglob("*.java"):
        java_files.append(str(filepath.relative_to(base)))
    return java_files

def read_file(repo_path: str, file_path_relative: str) -> str:
    """Read and return file content."""
    full_path = Path(repo_path) / file_path_relative
    if not full_path.exists():
        return f"Error: File {file_path_relative} not found."
    try:
        return full_path.read_text(encoding="utf-8")
    except Exception as e:
        return f"Error reading file {file_path_relative}: {str(e)}"

def write_file(repo_path: str, file_path_relative: str, content: str) -> str:
    """Write content to file. Returns confirmation."""
    full_path = Path(repo_path) / file_path_relative
    try:
        full_path.parent.mkdir(parents=True, exist_ok=True)
        full_path.write_text(content, encoding="utf-8")
        return f"Success: Updated {file_path_relative}"
    except Exception as e:
        return f"Error writing file {file_path_relative}: {str(e)}"

def find_vulnerable_pattern(repo_path: str, pattern: str) -> List[Dict]:
    """
    Grep-style search across all .java files.
    Returns list of dicts: [{"file": str, "line_number": int, "line_content": str}]
    """
    results = []
    base = Path(repo_path)
    if not base.exists():
        return results
        
    try:
        regex = re.compile(pattern)
    except re.error as e:
        return [{"error": f"Invalid regex pattern: {str(e)}"}]
        
    for filepath in base.rglob("*.java"):
        rel_path = str(filepath.relative_to(base))
        try:
            lines = filepath.read_text(encoding="utf-8").splitlines()
            for i, line in enumerate(lines):
                if regex.search(line):
                    results.append({
                        "file": rel_path,
                        "line_number": i + 1,
                        "line_content": line.strip()
                    })
        except Exception:
            pass # Skip unreadable files
            
    return results
