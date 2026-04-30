"""
Error classifier for routing build failures.
"""
import logging
from google import genai
from ..config import GOOGLE_API_KEY, GEMINI_MODEL

log = logging.getLogger("ErrorClassifier")

DEPENDENCY_PATTERNS = [
    "could not resolve",
    "artifact",
    "version conflict",
    "dependency",
    "missing artifact",
    "not found in",
    "cannot download"
]

CODE_PATTERNS = [
    "cannot find symbol",
    "compilation error",
    "syntax error",
    "incompatible types",
    "package does not exist",
    "error:"
]

CLASSIFIER_PROMPT = """
You are a DevSecOps build error expert. Your job is to classify build errors as either "dependency" or "code".

Rules as context:
- Dependency errors usually involve: could not resolve, artifact, version conflict, missing artifact, not found in, cannot download, or missing plugins.
- Code errors usually involve: cannot find symbol, compilation error, syntax error, incompatible types, package does not exist, method cannot be applied, or syntax issues in Java files.

Analyze the following build output and output EXACTLY ONE WORD: either "dependency" or "code". Do not output any markdown, punctuation, or explanation.
"""

# Initialize client globally
_client = None
try:
    if GOOGLE_API_KEY and GOOGLE_API_KEY != "mock-default-if-not-set":
        _client = genai.Client(api_key=GOOGLE_API_KEY)
except Exception as e:
    log.warning(f"Failed to initialize Gemini Client for error classification: {e}")

def classify_build_error(build_output: str) -> str:
    """
    Analyzes Maven/build output to classify the error type.
    Uses LLM for intelligent routing, falling back to substring matching on failure.
    Returns: 'dependency' | 'code'
    """
    # 1. Try LLM Classification
    if _client and build_output.strip():
        try:
            response = _client.models.generate_content(
                model=GEMINI_MODEL,
                contents=build_output,
                config=genai.types.GenerateContentConfig(
                    system_instruction=CLASSIFIER_PROMPT,
                    temperature=0.1
                )
            )
            if response and response.text:
                result = response.text.strip().lower()
                if "dependency" in result:
                    return "dependency"
                if "code" in result:
                    return "code"
        except Exception as e:
            log.warning(f"LLM classification failed, falling back to rules: {e}")

    # 2. Fallback to rule-based classification
    stderr_lower = build_output.lower()
    
    # Check dependency patterns first
    for pattern in DEPENDENCY_PATTERNS:
        if pattern in stderr_lower:
            return "dependency"
            
    # Then code patterns
    for pattern in CODE_PATTERNS:
        if pattern in stderr_lower:
            return "code"
            
    # Default fallback is code issue
    return "code"

