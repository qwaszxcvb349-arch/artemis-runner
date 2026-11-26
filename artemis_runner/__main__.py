"""Runner entry: poll the bot for jobs for a limited time, run them, exit.

env: ARTEMIS_URL, RUNNER_SECRET, RUNNER_MINUTES (default 14), CHROME_PATH (opt)
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time

from artemis_runner.agent import Agent
from artemis_runner.http_bridge import BotClient, HttpBridge


def main() -> int:
    url, secret = os.environ.get("ARTEMIS_URL", ""), os.environ.get("RUNNER_SECRET", "")
    if not url or not secret:
        print("ARTEMIS_URL and RUNNER_SECRET are required", file=sys.stderr)
        return 2
    end = time.time() + float(os.environ.get("RUNNER_MINUTES", "14")) * 60
    client = BotClient(url, secret)
    work = tempfile.mkdtemp(prefix="artemis-runner-")
    agent = Agent(work, record_video=False, poll=2.0)
    done = 0
    while time.time() < end:
        try:
            job = client.claim()
        except Exception as e:      # network blip: keep polling, never crash the run
            print("claim failed:", type(e).__name__, file=sys.stderr)
            time.sleep(10)
            continue
        if not job:
            time.sleep(5)
            continue
        bridge = HttpBridge(client, job["id"])
        try:
            agent.run(job, bridge)
        except Exception as e:
            bridge.fail(f"runner error: {type(e).__name__}", False)
        done += 1
        shutil.rmtree(os.path.join(work, job["id"]), ignore_errors=True)   # no leftovers
    print(f"finished, jobs run: {done}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
