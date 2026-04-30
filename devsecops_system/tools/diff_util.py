"""
Diff generation utility for producing before/after views.
"""
import difflib

def generate_diff(before: str, after: str, filename: str) -> str:
    """
    Generates a unified diff string.
    """
    before_lines = before.splitlines(keepends=True)
    after_lines = after.splitlines(keepends=True)
    
    diff = difflib.unified_diff(
        before_lines,
        after_lines,
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        n=3
    )
    
    return "".join(diff)
