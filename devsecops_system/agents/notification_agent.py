import logging
import sys

log = logging.getLogger("NotificationAgent")

class NotificationAgent:
    """
    Prints structured remediation notifications.
    Uses safe ASCII output to avoid Windows cp1252 encode errors.
    """
    def __init__(self, name="notification_agent"):
        self.name = name

    def execute(self, session_summary: dict):
        status = session_summary.get("status", "unknown")
        icon   = "[RESOLVED]" if status == "resolved" else "[UNRESOLVED]"

        lines = [
            "=" * 60,
            "  DevSecOps Remediation - Final Notification",
            "=" * 60,
            f"  Issue ID        : {session_summary.get('issue_id', 'N/A')}",
            f"  Status          : {icon} {status.upper()}",
            f"  Build retries   : {session_summary.get('build_retries', 0)}/3",
            f"  Analysis retries: {session_summary.get('analysis_retries', 0)}/3",
            f"  Branch          : {session_summary.get('branch', 'N/A')}",
            f"  History events  : {session_summary.get('history_len', 0)}",
            "=" * 60,
        ]

        output = "\n".join(lines)

        # Write using UTF-8 to avoid cp1252 errors on Windows terminal
        sys.stdout.buffer.write((output + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()

        log.info(
            "Notification sent for %s: %s",
            session_summary.get("issue_id"),
            status.upper()
        )
