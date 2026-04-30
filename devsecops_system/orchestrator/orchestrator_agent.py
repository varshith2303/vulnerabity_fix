"""
OrchestratorAgent — Rule-based BaseAgent that manages the full remediation lifecycle.

Architecture:
  - Planner: direct LLM call (pure JSON triage, no tool use required).
  - Dependency, CodeFix, Analysis, Report: properly delegated to the specialized
    LlmAgent sub-agents defined in agents/ via ADK's run_async pattern.
  - ctx.session.state is the shared communication bus: the orchestrator seeds
    per-issue context (repo_path, description, nvd_data, etc.) into state before
    calling each sub-agent, and reads results back afterward.

NOTE on ADK + Pydantic:
  BaseAgent inherits from pydantic.BaseModel, so arbitrary attributes cannot be
  set in __init__. We declare helpers as typed class fields and use
  model_config = ConfigDict(arbitrary_types_allowed=True).
"""
import json
import logging
import time
from typing import Any, AsyncGenerator

from google.adk.agents import BaseAgent
from google.adk.events import Event
from google.adk.agents.invocation_context import InvocationContext
from google import genai
from pydantic import ConfigDict

from ..config import MAX_RETRIES, MAX_ANALYSIS_RETRIES, GEMINI_MODEL, GOOGLE_API_KEY
from ..memory.session_store import SessionStore
from ..workspace.workspace_manager import WorkspaceManager
from ..tools.error_classifier import classify_build_error
from ..agents.notification_agent import NotificationAgent

# ── Import specialized sub-agents ─────────────────────────────────────────────
from ..agents.dependency_agent import dependency_agent
from ..agents.code_fix_agent import code_fix_agent
from ..agents.analysis_agent import analysis_agent
from ..agents.report_agent import report_agent

log = logging.getLogger("Orchestrator")

# ── LLM helper retained ONLY for the Planner ──────────────────────────────────
# The Planner is a pure JSON sorting step with no tool use, so a direct
# synchronous LLM call with retry logic is the simplest correct approach.
# All other agents are delegated via the ADK sub-agent pattern below.
_client = genai.Client(api_key=GOOGLE_API_KEY)

def _llm_call(system_instruction: str, user_message: str, max_attempts: int = 4) -> str:
    """
    Synchronous Gemini call with exponential backoff for 429/503 errors.
    Used only by the Planner step.
    """
    delay = 15
    for attempt in range(1, max_attempts + 1):
        try:
            response = _client.models.generate_content(
                model=GEMINI_MODEL,
                contents=user_message,
                config=genai.types.GenerateContentConfig(
                    system_instruction=system_instruction
                )
            )
            return response.text or ""
        except Exception as e:
            err_str = str(e)
            is_rate_limit = "429" in err_str or "RESOURCE_EXHAUSTED" in err_str
            is_overload   = "503" in err_str or "UNAVAILABLE" in err_str

            if (is_rate_limit or is_overload) and attempt < max_attempts:
                log.warning(
                    f"LLM call failed (attempt {attempt}/{max_attempts}): "
                    f"{'rate limit' if is_rate_limit else 'overload'}. "
                    f"Retrying in {delay}s..."
                )
                time.sleep(delay)
                delay = min(delay * 2, 120)
            else:
                raise

def _parse_json(text: str) -> dict:
    """Strip markdown code fences and parse JSON."""
    cleaned = text.replace("```json", "").replace("```", "").strip()
    return json.loads(cleaned)

# ── Planner system prompt ──────────────────────────────────────────────────────
PLANNER_PROMPT = """
You are a DevSecOps triage expert.

Given a list of vulnerability issues, you must:
1. Sort by priority: critical > high > medium > low
2. Within the SAME severity level, prioritize 'nexus' (dependency) issues BEFORE 'checkmarx' (code) issues.
3. Output ONLY valid JSON in this exact structure (no extra text), including ALL provided issues:

{
  "execution_plan": [
    {
      "issue_id": "...",
      "issue_type": "nexus|checkmarx",
      "priority": 1,
      "severity": "critical|high|medium|low",
      "repo_url": "...",
      "description": "..."
    }
  ]
}
"""

# ── Orchestrator ───────────────────────────────────────────────────────────────
class OrchestratorAgent(BaseAgent):
    """
    Rule-based orchestrator that delegates to specialized ADK LlmAgent sub-agents.

    Sub-agent delegation pattern:
      1. Seed per-issue context into ctx.session.state (repo_path, description, etc.)
      2. Call sub_agent.run_async(ctx) — the agent reads state via its instruction
         template variables and uses its registered tools to do the actual work.
      3. After the async-for loop ends, read results back from the filesystem or
         session store for diff tracking and routing decisions.

    Sub-agents registered:
      - dependency_agent  : fixes vulnerable pom.xml dependencies
      - code_fix_agent    : patches vulnerable Java source files
      - analysis_agent    : scans fixed code for remaining issues (Checkmarx sim)
      - report_agent      : decides next routing action from analysis results
    """
    model_config = ConfigDict(arbitrary_types_allowed=True)

    # Pydantic fields — declared at class level so Pydantic allows them
    workspace: Any = None
    store:     Any = None
    notifier:  Any = None

    def model_post_init(self, __context: Any) -> None:
        """Called by Pydantic after __init__. Safe place to set mutable state."""
        object.__setattr__(self, "workspace", WorkspaceManager())
        object.__setattr__(self, "store",     SessionStore())
        object.__setattr__(self, "notifier",  NotificationAgent())
        # Register sub-agents with the ADK framework for lifecycle management
        object.__setattr__(self, "sub_agents", [
            dependency_agent,
            code_fix_agent,
            analysis_agent,
            report_agent,
        ])

    # ── ADK required abstract method ──────────────────────────────────────────
    async def _run_async_impl(
        self, ctx: InvocationContext
    ) -> AsyncGenerator[Event, None]:
        """ADK entry point — delegates to the core pipeline."""
        issues = ctx.session.state.get("issues", [])
        async for event in self._execute(ctx, issues):
            yield event

    # ── Public entry point for direct (non-ADK runner) use ────────────────────
    async def execute(self, issues: list) -> dict:
        """
        Compatibility entry point for direct invocation from main.py.

        Uses the ADK Runner + InMemorySessionService to create a real
        InvocationContext. This is required because sub_agent.run_async(ctx)
        calls ctx.model_copy() internally — a Pydantic method that only
        exists on a genuine InvocationContext, not a plain mock object.
        """
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService
        from google.genai import types

        APP_NAME = "devsecops_system"
        USER_ID  = "devsecops_runner"

        session_service = InMemorySessionService()

        # Create a session and seed initial state
        # create_session is async in ADK >= 0.3.x
        session = await session_service.create_session(
            app_name=APP_NAME,
            user_id=USER_ID,
            state={"issues": issues},
        )

        runner = Runner(
            agent=self,
            app_name=APP_NAME,
            session_service=session_service,
        )

        # Consume all events — the real work happens via side-effects
        # (store updates, file writes, notifications)
        async for _ in runner.run_async(
            user_id=USER_ID,
            session_id=session.id,
            new_message=types.Content(
                role="user",
                parts=[types.Part(text="Process all issues in the execution plan.")],
            ),
        ):
            pass

        return {"status": "completed"}

    # ── Core pipeline ──────────────────────────────────────────────────────────
    async def _execute(
        self, ctx: Any, issues: list
    ) -> AsyncGenerator[Event, None]:
        if not issues:
            log.warning("No issues received.")
            yield Event(author=self.name, content=None)
            return

        log.info(f"Received {len(issues)} issue(s). Running Planner...")

        # ── Step 1: Planner ───────────────────────────────────────────────────
        # Pure JSON sort/triage — no file access or tool use needed, so a direct
        # synchronous LLM call is used here rather than delegating to a sub-agent.
        plan_text = ""
        try:
            plan_text = _llm_call(PLANNER_PROMPT, json.dumps(issues))
            plan = _parse_json(plan_text)
        except Exception as e:
            log.error(f"Planner failed: {e}\nRaw output: {plan_text!r}")
            yield Event(author=self.name, content=None)
            return

        log.info(f"Execution plan:\n{json.dumps(plan, indent=2)}")

        # ── Step 2: Process each issue in priority order ──────────────────────
        for item in plan.get("execution_plan", []):
            issue_id    = item["issue_id"]
            issue_type  = item["issue_type"]
            repo_url    = item["repo_url"]
            description = item["description"]

            log.info(f"\n{'='*60}")
            log.info(
                f"Processing: {issue_id} | Type: {issue_type} | "
                f"Severity: {item['severity']}"
            )

            # Clone repo and create a dedicated fix branch
            try:
                repo_path = self.workspace.clone_repo(repo_url, issue_id)
                branch    = self.workspace.create_branch(repo_path, issue_id)
            except Exception as e:
                log.error(f"Workspace setup failed for {issue_id}: {e}")
                continue

            self.store.init_issue(issue_id)
            self.store.set(issue_id, "repo_path",       repo_path)
            self.store.set(issue_id, "current_branch",  branch)

            # ── Seed shared context into session state for sub-agents ─────────
            # Each sub-agent's instruction uses {repo_path} / {description} /
            # {nvd_data} template variables that ADK fills from session.state.
            ctx.session.state["repo_path"]   = repo_path
            ctx.session.state["description"] = description

            analysis_retry = 0

            # ── Outer loop: analysis → fix retries ────────────────────────────
            while analysis_retry < MAX_ANALYSIS_RETRIES:
                log.info(
                    f"[{issue_id}] Analysis cycle "
                    f"{analysis_retry + 1}/{MAX_ANALYSIS_RETRIES}"
                )

                routing = self.store.get(issue_id, "report_routing") or issue_type

                import asyncio

                # ── Initial fix ───────────────────────────────────────────────
                if routing in ("nexus", "dependency"):
                    await asyncio.sleep(15)  # Pace to avoid 429 RESOURCE_EXHAUSTED
                    async for event in self._run_dependency_agent(
                        ctx, repo_path, description, issue_id
                    ):
                        yield event
                else:
                    await asyncio.sleep(15)  # Pace to avoid 429 RESOURCE_EXHAUSTED
                    async for event in self._run_code_fix_agent(
                        ctx, repo_path, description, issue_id, build_error=None
                    ):
                        yield event

                # ── Inner loop: build retries ─────────────────────────────────
                build_retry   = 0
                build_success = False

                while build_retry < MAX_RETRIES:
                    log.info(
                        f"[{issue_id}] Build attempt {build_retry + 1}/{MAX_RETRIES}"
                    )
                    build_result = self.workspace.run_build(repo_path)

                    self.store.set(issue_id, "compile_results", build_result)
                    self.store.append_history(
                        issue_id, {"event": "build", "result": build_result}
                    )

                    if build_result["returncode"] == 0:
                        build_success = True
                        log.info(f"[{issue_id}] Build SUCCESS ✅")
                        break

                    full_output = f"{build_result.get('stdout', '')}\n{build_result.get('stderr', '')}"
                    error_type  = classify_build_error(full_output)
                    build_retry += 1
                    self.store.set(issue_id, "build_retry_count", build_retry)

                    if build_retry >= MAX_RETRIES:
                        log.warning(f"[{issue_id}] Build retries exhausted ❌")
                        break

                    log.info(
                        f"[{issue_id}] Build FAILED (type: {error_type}). "
                        "Routing to fix agent..."
                    )
                    
                    # Truncate full output to prevent overwhelming the LLM
                    output_lines = full_output.splitlines()
                    if len(output_lines) > 100:
                        truncated_output = "\n".join(output_lines[-100:])
                        truncated_output = f"...[truncated output]...\n{truncated_output}"
                    else:
                        truncated_output = full_output
                        
                    if error_type == "dependency":
                        await asyncio.sleep(15)  # Pace to avoid 429
                        async for event in self._run_dependency_agent(
                            ctx, repo_path, description, issue_id
                        ):
                            yield event
                    else:
                        await asyncio.sleep(15)  # Pace to avoid 429
                        async for event in self._run_code_fix_agent(
                            ctx, repo_path, description, issue_id,
                            build_error=truncated_output
                        ):
                            yield event

                # Build exhausted → mark unresolved and skip analysis
                if not build_success:
                    self.store.set(issue_id, "final_status", "unresolved")
                    break

                # ── Analysis Agent (Checkmarx sim) ────────────────────────────
                log.info(f"[{issue_id}] Running Analysis Agent...")
                await asyncio.sleep(15)  # Pace to avoid 429
                async for event in self._run_analysis_agent(ctx, repo_path, issue_id):
                    yield event

                # ── Report Agent (triage / routing) ───────────────────────────
                log.info(f"[{issue_id}] Running Report Agent...")
                analysis_res = self.store.get(issue_id, "analysis_results") or {
                    "clean": False, "vulnerabilities": []
                }
                await asyncio.sleep(15)  # Pace to avoid 429
                async for event in self._run_report_agent(ctx, analysis_res, issue_id):
                    yield event

                routing_decision = self.store.get(issue_id, "report_routing") or "notify"

                if routing_decision == "notify":
                    log.info(f"[{issue_id}] Analysis clean. Committing fix ✅")
                    try:
                        self.workspace.git_commit(
                            repo_path, f"fix: resolved {issue_id}"
                        )
                    except Exception as e:
                        log.warning(f"[{issue_id}] Git commit failed (non-fatal): {e}")

                    # Push the fix branch to GitHub so it can be reviewed / PR'd
                    branch = self.store.get(issue_id, "current_branch") or f"fix/{issue_id}"
                    try:
                        self.workspace.git_push(repo_path, branch)
                        log.info(
                            f"[{issue_id}] Pushed branch '{branch}' to origin ✅ "
                            f"— open a PR at your repository's GitHub page."
                        )
                        self.store.set(issue_id, "pushed_branch", branch)
                    except Exception as e:
                        log.warning(
                            f"[{issue_id}] Git push failed (non-fatal): {e}\n"
                            "Tip: ensure your repo_url uses a PAT token or SSH key "
                            "and the remote is reachable."
                        )

                    self.store.set(issue_id, "final_status", "resolved")
                    break

                # Still dirty → increment analysis retry counter and loop
                analysis_retry += 1
                self.store.set(issue_id, "analysis_retry_count", analysis_retry)

                if analysis_retry >= MAX_ANALYSIS_RETRIES:
                    log.warning(f"[{issue_id}] Analysis retries exhausted ❌")
                    self.store.set(issue_id, "final_status", "unresolved")
                    break

                log.info(
                    f"[{issue_id}] Re-routing to "
                    f"'{routing_decision}' for next cycle..."
                )

            # ── Notification (always fires, once per issue) ───────────────────
            summary = self.store.get_session_summary(issue_id)
            self.notifier.execute(summary)

        log.info("Orchestrator: All issues processed.")
        yield Event(author=self.name, content=None)

    # ── Sub-agent delegation wrappers ─────────────────────────────────────────

    async def _run_dependency_agent(
        self,
        ctx:         Any,
        repo_path:   str,
        description: str,
        issue_id:    str,
    ) -> AsyncGenerator[Event, None]:
        """
        Delegates to dependency_agent (LlmAgent).

        The agent reads its context via instruction template variables:
          {repo_path}   — where to find pom.xml
          {description} — what vulnerability to fix
          {nvd_data}    — known-safe version data from NVD mock

        It calls its own tools (read_pom_xml, update_dependency_version,
        get_safe_version) to do the actual file patching.
        After delegation, we snapshot the updated pom.xml for diff tracking.
        """
        from pathlib import Path
        from ..tools.nvd_mock import get_all_known_vulns

        pom_path = Path(repo_path) / "pom.xml"
        if not pom_path.exists():
            log.error(f"[{issue_id}] pom.xml not found at {repo_path}")
            return

        before_pom = pom_path.read_text(encoding="utf-8")

        previous_changes_context = self._build_previous_changes_context(issue_id)

        # Provide full context for the agent's instruction template variables
        ctx.session.state["repo_path"]   = repo_path
        ctx.session.state["description"] = description
        ctx.session.state["nvd_data"]    = json.dumps(get_all_known_vulns())
        ctx.session.state["previous_changes_context"] = previous_changes_context

        log.info(f"[{issue_id}] → Delegating to dependency_agent")
        async for event in dependency_agent.run_async(ctx):
            yield event

        # After delegation: read back the updated file for diff/audit tracking
        try:
            updated_pom = pom_path.read_text(encoding="utf-8")
            self.store.set(issue_id, "before_code",        {"pom.xml": before_pom})
            self.store.set(issue_id, "after_code",         {"pom.xml": updated_pom})
            self.store.set(issue_id, "dependency_changes", [
                {"file": "pom.xml", "action": "version_updated"}
            ])
            self.store.append_history(
                issue_id, {"event": "dependency_fix", "status": "done"}
            )
            log.info(f"[{issue_id}] dependency_agent: pom.xml updated ✅")
        except Exception as e:
            log.error(f"[{issue_id}] dependency_agent post-processing error: {e}")

    async def _run_code_fix_agent(
        self,
        ctx:         Any,
        repo_path:   str,
        description: str,
        issue_id:    str,
        build_error: str | None = None,
    ) -> AsyncGenerator[Event, None]:
        """
        Delegates to code_fix_agent (LlmAgent).

        The agent reads its context via instruction template variables:
          {repo_path}   — where to find Java files
          {description} — what vulnerability to fix
          {build_error} — compiler error on retry (empty string if first attempt)

        It calls its own tools (search_java_files, find_vulnerable_pattern,
        read_file, write_file) to locate and patch the vulnerable code.
        After delegation, we snapshot the Java files for diff/audit tracking.
        """
        from ..tools.file_tools import search_java_files, read_file

        java_files = search_java_files(repo_path)
        if not java_files:
            log.warning(f"[{issue_id}] No Java files found in {repo_path}")
            return

        # Snapshot before-state for diff tracking
        before_map = {
            f: read_file(repo_path, f)
            for f in java_files
            if not read_file(repo_path, f).startswith("Error:")
        }

        previous_changes_context = self._build_previous_changes_context(issue_id)

        # Provide full context for the agent's instruction template variables
        ctx.session.state["repo_path"]   = repo_path
        ctx.session.state["description"] = description
        ctx.session.state["build_error"] = build_error or ""
        ctx.session.state["previous_changes_context"] = previous_changes_context

        log.info(f"[{issue_id}] → Delegating to code_fix_agent")
        async for event in code_fix_agent.run_async(ctx):
            yield event

        # After delegation: snapshot after-state for diff/audit tracking
        try:
            after_map = {
                f: read_file(repo_path, f)
                for f in java_files
                if not read_file(repo_path, f).startswith("Error:")
            }
            self.store.set(issue_id, "before_code", before_map)
            self.store.set(issue_id, "after_code",  after_map)
            self.store.append_history(
                issue_id, {"event": "code_fix", "files": list(java_files)}
            )
            log.info(
                f"[{issue_id}] code_fix_agent: "
                f"{len(java_files)} Java file(s) processed ✅"
            )
        except Exception as e:
            log.error(f"[{issue_id}] code_fix_agent post-processing error: {e}")

    async def _run_analysis_agent(
        self,
        ctx:       Any,
        repo_path: str,
        issue_id:  str,
    ) -> AsyncGenerator[Event, None]:
        """
        Delegates to analysis_agent (LlmAgent).

        The agent reads {repo_path} from session state, then calls
        search_java_files and read_file to scan the code for remaining
        vulnerabilities, outputting a JSON result.

        We capture the agent's final text response, parse the JSON, and
        store the result in the session store for the Report Agent to consume.
        """
        ctx.session.state["repo_path"] = repo_path

        log.info(f"[{issue_id}] → Delegating to analysis_agent")

        final_text = ""
        async for event in analysis_agent.run_async(ctx):
            yield event
            # Capture the last text part from the agent's response events
            if event.content and event.content.parts:
                for part in event.content.parts:
                    if hasattr(part, "text") and part.text:
                        final_text = part.text

        # Parse the agent's JSON response and persist it
        try:
            analysis_res = _parse_json(final_text)
        except Exception as e:
            log.warning(
                f"[{issue_id}] analysis_agent response parse failed: {e}. "
                "Assuming dirty."
            )
            analysis_res = {
                "clean": False,
                "vulnerabilities": [{"type": "parse_error", "description": str(e)}],
            }

        self.store.set(issue_id, "analysis_results", analysis_res)
        self.store.append_history(
            issue_id, {"event": "analysis", "result": analysis_res}
        )
        log.info(
            f"[{issue_id}] analysis_agent: clean={analysis_res.get('clean')}"
        )

    async def _run_report_agent(
        self,
        ctx:          Any,
        analysis_res: dict,
        issue_id:     str,
    ) -> AsyncGenerator[Event, None]:
        """
        Delegates to report_agent (LlmAgent).

        The agent reads {analysis_results} from session state (injected below)
        and returns a JSON routing decision: "notify", "dependency", or "code".

        We parse the decision and store it for the outer loop to act on.
        """
        # Inject analysis results so the agent's instruction template can render them
        ctx.session.state["analysis_results"] = json.dumps(analysis_res)

        log.info(f"[{issue_id}] → Delegating to report_agent")

        final_text = ""
        async for event in report_agent.run_async(ctx):
            yield event
            if event.content and event.content.parts:
                for part in event.content.parts:
                    if hasattr(part, "text") and part.text:
                        final_text = part.text

        # Parse the routing decision
        try:
            report_res = _parse_json(final_text)
            decision   = report_res.get("report_routing", "code")
        except Exception as e:
            log.warning(
                f"[{issue_id}] report_agent response parse failed: {e}. "
                "Defaulting to 'notify'."
            )
            decision = "notify"

        self.store.set(issue_id, "report_routing", decision)
        self.store.append_history(
            issue_id, {"event": "report_triage", "routing": decision}
        )
        log.info(f"[{issue_id}] report_agent decision: '{decision}'")

    def _build_previous_changes_context(self, issue_id: str, max_chars: int = 12000) -> str:
        """
        Build a compact JSON context string that summarizes previous attempts.

        This is injected into fix agents so they can avoid repeating ineffective
        edits and preserve successful prior changes.
        """
        state = self.store.get_all(issue_id) or {}

        context = {
            "issue_id": issue_id,
            "build_retry_count": state.get("build_retry_count", 0),
            "analysis_retry_count": state.get("analysis_retry_count", 0),
            "dependency_changes": state.get("dependency_changes", []),
            "history": state.get("history", []),
            "analysis_results": state.get("analysis_results", {}),
            "before_code": state.get("before_code", {}),
            "after_code": state.get("after_code", {}),
        }

        raw = json.dumps(context, ensure_ascii=True)
        if len(raw) <= max_chars:
            return raw

        # Keep recent history and code snapshots when context gets too large.
        history = context.get("history", [])
        trimmed_context = {
            "issue_id": issue_id,
            "build_retry_count": context["build_retry_count"],
            "analysis_retry_count": context["analysis_retry_count"],
            "dependency_changes": context["dependency_changes"],
            "history": history[-12:] if isinstance(history, list) else history,
            "analysis_results": context["analysis_results"],
            "before_code": context["before_code"],
            "after_code": context["after_code"],
            "note": "Context truncated to recent history to fit prompt budget.",
        }
        trimmed = json.dumps(trimmed_context, ensure_ascii=True)

        if len(trimmed) <= max_chars:
            return trimmed

        minimal_context = {
            "issue_id": issue_id,
            "build_retry_count": context["build_retry_count"],
            "analysis_retry_count": context["analysis_retry_count"],
            "dependency_changes": context["dependency_changes"],
            "history": history[-6:] if isinstance(history, list) else history,
            "analysis_results": context["analysis_results"],
            "note": "Context minimized due to size.",
        }
        return json.dumps(minimal_context, ensure_ascii=True)
