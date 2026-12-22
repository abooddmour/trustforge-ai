"""Post/update the TrustForge comment. Never fails the job if the token is read-only (fork PRs); the action
has already written the verdict to the job summary."""
import os
import sys
from pathlib import Path

from trustforge.comment import upsert_pr_comment

body = Path(sys.argv[1]).read_text()
author = os.environ.get("TF_COMMENT_AUTHOR") or "github-actions[bot]"
try:
    print("comment", upsert_pr_comment(os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]), body, os.environ["GITHUB_TOKEN"], author=author))
except Exception as e:  # noqa: BLE001 - fork PRs get a read-only token: the job summary above still has the verdict
    print(f"could not post comment ({type(e).__name__}); verdict is in the job summary")
