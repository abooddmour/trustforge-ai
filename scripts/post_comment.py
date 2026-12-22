"""Post/update the TrustForge comment. Never fails the job if the token is read-only (fork PRs)."""
import os
import sys
from pathlib import Path

from trustforge.comment import upsert_pr_comment

body = Path(sys.argv[1]).read_text()
summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    Path(summary).write_text(body)
try:
    print("comment", upsert_pr_comment(os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]), body, os.environ["GITHUB_TOKEN"]))
except Exception as e:  # noqa: BLE001 - fork PRs get a read-only token: the job summary above still has the verdict
    print(f"could not post comment ({type(e).__name__}); verdict is in the job summary")
