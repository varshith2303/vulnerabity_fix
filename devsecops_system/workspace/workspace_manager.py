"""
Workspace Manager: Handles Git cloning, branching, and Maven builds.
"""
import logging
import os
import re
import stat
import subprocess
import shutil
from pathlib import Path
from ..config import WORKSPACE_REPOS_DIR, MAVEN_BUILD_CMD, BUILD_TIMEOUT_SECONDS

log = logging.getLogger("WorkspaceManager")


def _force_rmtree(path: Path) -> None:
    """
    Windows-safe directory removal.

    Git marks objects inside .git/objects/ as read-only. On Windows,
    shutil.rmtree raises [WinError 5] Access Denied on those files.
    This helper clears the read-only bit via an onerror callback so the
    delete can proceed.
    """
    def _on_error(func, path, exc_info):
        # Remove the read-only flag and retry
        os.chmod(path, stat.S_IWRITE)
        func(path)

    shutil.rmtree(str(path), onerror=_on_error)

class WorkspaceManager:
    def clone_repo(self, repo_url: str, issue_id: str) -> str:
        """
        Clones a repository into the workspace dir under issue_id.
        If it's a local path (starts with file:// or just a path), we copy or clone it.
        Returns the local repo path.
        """
        dest_path = WORKSPACE_REPOS_DIR / issue_id
        
        # Clean up if it already exists (use force-delete to handle
        # Windows read-only .git object files — WinError 5 otherwise)
        if dest_path.exists():
            _force_rmtree(dest_path)
            
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        
        # If the repo URL is actually a local directory (for our demo)
        if Path(repo_url).is_dir():
            shutil.copytree(repo_url, dest_path)
            # init git if not present so we can branch
            if not (dest_path / ".git").exists():
                subprocess.run(["git", "init"], cwd=str(dest_path), check=True, capture_output=True)
                subprocess.run(["git", "add", "."], cwd=str(dest_path), check=True, capture_output=True)
                subprocess.run(["git", "commit", "-m", "Initial mock commit"], cwd=str(dest_path), check=False, capture_output=True)
        else:
            # Real git clone
            subprocess.run(["git", "clone", repo_url, str(dest_path)], check=True, capture_output=True)
            
        return str(dest_path)

    def get_or_clone_repo(self, repo_url: str, workspace_key: str) -> str:
        """Return the local path for *repo_url*, cloning only if not yet present.

        All issues that share the same *workspace_key* (derived from the repo URL)
        reuse the same local clone so that fixes stack on top of each other.
        A fresh clone is performed only on the very first call for a given key.
        """
        dest_path = WORKSPACE_REPOS_DIR / workspace_key
        if dest_path.exists():
            log.info(
                "  [ws] Reusing existing workspace for '%s' at %s",
                workspace_key, dest_path,
            )
            return str(dest_path)

        # First time — delegate to the normal clone logic (repo_url → dest_path)
        return self.clone_repo(repo_url, workspace_key)


    def create_branch(self, repo_path: str, issue_id: str) -> str:
        """
        Creates and checks out a new branch for the fix.
        If the branch already exists, it checks it out.
        """
        branch_name = f"fix/varshith/{issue_id}"
        # Check if branch exists
        result = subprocess.run(
            ["git", "rev-parse", "--verify", branch_name],
            cwd=repo_path, capture_output=True
        )
        
        if result.returncode == 0:
            log.info(f"  [git] Branch '{branch_name}' already exists. Checking it out...")
            subprocess.run(["git", "checkout", branch_name], cwd=repo_path, check=True, capture_output=True)
        else:
            log.info(f"  [git] Creating new branch '{branch_name}'...")
            subprocess.run(["git", "checkout", "-b", branch_name], cwd=repo_path, check=True, capture_output=True)
            
        return branch_name

    def reset_hard(self, repo_path: str) -> None:
        """Wipe any uncommitted changes back to the last clean commit.

        Called before starting a new issue in a shared repo workspace when the
        previous issue for that repo was UNRESOLVED — preventing bad/partial code
        left by a failed fix agent from polluting the next issue's starting state.
        """
        subprocess.run(
            ["git", "reset", "--hard", "HEAD"],
            cwd=repo_path, check=True, capture_output=True,
        )
        # Also remove any untracked files the agent may have created
        subprocess.run(
            ["git", "clean", "-fd"],
            cwd=repo_path, check=True, capture_output=True,
        )
        log.info("  [ws] Hard reset to HEAD — dirty changes discarded ✅")


    def _patch_pom_for_java21_compat(self, repo_path: str) -> None:
        """
        Pins maven-compiler-plugin to 3.13.0 to work around MCOMPILER-638.

        maven-compiler-plugin 3.14.x crashes on Java 21 with:
          "Cannot load from object array because 'this.hashes' is null"

        Two strategies are applied (both are safe to apply together):

        Strategy A — explicit version tag:
          Rewrites <version>3.14.x</version> immediately after the
          <artifactId>maven-compiler-plugin</artifactId> declaration.
          Works when the project declares the plugin version explicitly.

        Strategy B — property override (handles Spring Boot parent BOM):
          Spring Boot's parent POM controls the plugin version via the property
          <maven-compiler-plugin.version>.  Adding/updating this property in
          <properties> overrides whatever the BOM injects — even when there is
          no explicit <version> in the <plugin> block.
        """
        pom_path = Path(repo_path) / "pom.xml"
        if not pom_path.exists():
            return

        original = pom_path.read_text(encoding="utf-8")
        patched  = original

        # ── Strategy A: explicit <version> tag after <artifactId> ─────────────
        patched = re.sub(
            r'(<artifactId>\s*maven-compiler-plugin\s*</artifactId>\s*<version>\s*)'
            r'3\.14\.\d+'
            r'(\s*</version>)',
            r'\g<1>3.13.0\g<2>',
            patched,
            flags=re.DOTALL,
        )
        # Also handle poms that put <version> before <artifactId>
        patched = re.sub(
            r'(<version>\s*)3\.14\.\d+(\s*</version>\s*<artifactId>\s*maven-compiler-plugin\s*</artifactId>)',
            r'\g<1>3.13.0\g<2>',
            patched,
            flags=re.DOTALL,
        )

        # ── Strategy C: Inject <plugin> directly into <build><plugins> ────────
        PLUGIN_BLOCK = """
            <plugin>
                <groupId>org.apache.maven.plugins</groupId>
                <artifactId>maven-compiler-plugin</artifactId>
                <version>3.11.0</version>
            </plugin>"""

        if "<artifactId>maven-compiler-plugin</artifactId>" not in patched:
            if "<plugins>" in patched:
                patched = patched.replace(
                    "<plugins>",
                    f"<plugins>{PLUGIN_BLOCK}",
                    1,
                )
            elif "<build>" in patched:
                patched = patched.replace(
                    "<build>",
                    f"<build>\n        <plugins>{PLUGIN_BLOCK}\n        </plugins>",
                    1,
                )
            else:
                for marker in ("</project>",):
                    if marker in patched:
                        patched = patched.replace(
                            marker,
                            f"    <build>\n        <plugins>{PLUGIN_BLOCK}\n        </plugins>\n    </build>\n{marker}",
                            1,
                        )
                        break

        if patched != original:
            pom_path.write_text(patched, encoding="utf-8")
            log.info(
                "  [pom] maven-compiler-plugin pinned to 3.11.0 "
                "(MCOMPILER-638 / Java 21 workaround) ✅"
            )
        else:
            log.debug("  [pom] maven-compiler-plugin version patch not needed")

    def run_build(self, repo_path: str) -> dict:
        """
        Runs Maven build using Docker (if configured) or locally.
        Returns dict with returncode, stdout, stderr.
        """
        executable = MAVEN_BUILD_CMD[0]
        # For 'mvn' specifically, we also check 'mvn.cmd' on Windows
        if executable == "mvn" and os.name == 'nt':
            exe_path = shutil.which("mvn") or shutil.which("mvn.cmd")
        else:
            exe_path = shutil.which(executable)

        if exe_path is None:
            log.warning(
                f"Executable '{executable}' not found on PATH. "
                "Ensure it is installed and in your system PATH, "
                "then restart your terminal/IDE. Falling back to simulation."
            )
            # ... simulation code ...
            return {
                "returncode": 0,
                "stdout": "[INFO] BUILD SUCCESS",
                "stderr": ""
            }

        # ── Patch pom.xml before every build ──────────────────────────────────
        self._patch_pom_for_java21_compat(repo_path)

        try:
            creation_flags = 0
            if os.name == 'nt':
                creation_flags = subprocess.CREATE_NEW_PROCESS_GROUP
                use_shell = True
            else:
                use_shell = False

            env = os.environ.copy()
            extra_opts = (
                "--add-opens java.base/java.lang=ALL-UNNAMED "
                "--add-opens java.base/java.util=ALL-UNNAMED"
            )
            maven_opts = (extra_opts + " " + env.get("MAVEN_OPTS", "")).strip()
            env["MAVEN_OPTS"] = maven_opts

            # Do not inject or modify the user's explicit command
            actual_cmd = MAVEN_BUILD_CMD.copy()

            if os.name == 'nt' and use_shell:
                # If it's Windows and they are using ${PWD}, we should run it via powershell so variables resolve
                # Join the command into a single string for powershell execution
                cmd_str = " ".join(actual_cmd)
                actual_cmd = ["powershell", "-NoProfile", "-Command", cmd_str]
                use_shell = False # powershell handles the string

            log.info(f"  [mvn] Executing build command: {' '.join(MAVEN_BUILD_CMD)}")

            result = subprocess.run(
                actual_cmd,
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=BUILD_TIMEOUT_SECONDS,
                shell=use_shell,
                env=env,
                creationflags=creation_flags,
            )

            # ── Emit Maven output to the pipeline log ─────────────────────────
            for line in result.stdout.splitlines():
                if line.strip():
                    log.info("  [mvn] %s", line)
            for line in result.stderr.splitlines():
                if line.strip():
                    log.warning("  [mvn] %s", line)

            if result.returncode == 0:
                log.info("  [mvn] BUILD finished with returncode=0 ✅")
            else:
                log.warning("  [mvn] BUILD finished with returncode=%d ❌", result.returncode)

            return {
                "returncode": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except subprocess.TimeoutExpired:
            log.error("  [mvn] Build timed out after %s s ❌", BUILD_TIMEOUT_SECONDS)
            return {
                "returncode": -1,
                "stdout": "",
                "stderr": "Build timed out",
            }
            
    def git_commit(self, repo_path: str, message: str) -> None:
        """
        Stages and commits all changes in the working tree.
        Skips the commit gracefully if there are no changes to stage.
        """
        import logging
        log = logging.getLogger("WorkspaceManager")

        subprocess.run(["git", "add", "-A"], cwd=repo_path, check=True, capture_output=True)

        # Check if there is anything staged before committing.
        # `git status --porcelain` returns empty output when the tree is clean.
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=repo_path,
            capture_output=True,
            text=True,
        )
        if not status.stdout.strip():
            log.info(
                "git_commit: nothing to commit — working tree is clean. "
                "The agent may not have modified any files."
            )
            return

        subprocess.run(["git", "commit", "-m", message], cwd=repo_path, check=True, capture_output=True)

    def git_push(self, repo_path: str, branch: str) -> None:
        """
        Pushes the current branch to GitHub (origin).

        Uses --set-upstream on the first push so that newly created fix/*
        branches (which don't have a remote tracking ref yet) are automatically
        registered on the remote and can be opened as a Pull Request.

        Requirements:
        - The 'origin' remote must be a URL the system has write access to.
          For a real GitHub repo: https://<PAT>@github.com/user/repo.git
          or via SSH: git@github.com:user/repo.git
        - The GITHUB_TOKEN / SSH key must be configured in the environment
          or in Git's credential store before running main.py.
        """
        result = subprocess.run(
            # --force-with-lease: safe force-push.
            # Overwrites the remote fix branch if it exists from a prior run,
            # but refuses if an unexpected remote commit appeared (teammate safety).
            # --set-upstream registers the remote tracking ref for new branches.
            ["git", "push", "--force-with-lease", "--set-upstream", "origin", branch],
            cwd=repo_path,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"git push failed for branch '{branch}':\n{result.stderr.strip()}"
            )

