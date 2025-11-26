#!/usr/bin/env python3
"""Forwarder Repo Server

Serves the F-Droid forwarder repository at /repo and periodically (default 12h)
refreshes APKs + index using the existing helper scripts.

Environment variables:
  UPDATE_INTERVAL_HOURS  Interval between update cycles (default: 12)
  GITHUB_TOKEN           Token passed through to fetch script (optional)
  SIGN_INDEX             '1' to sign index if keystore present
  FORCE_UPDATE           '1' to force re-fetch even if version unchanged
  REPO_URL               Base URL for index metadata (optional)

Mount points / expected files:
  ./apps.json      Must be present (bind mount or baked into image)
  ./keystore.p12   Optional for signing (if SIGN_INDEX=1)

The process keeps a single background task running update cycles. It exposes:
  GET /health      Basic status including last update timestamp
  Static /repo     All repo artifacts for F-Droid client consumption

Notes:
  - fetch_apks.py already skips downloads when versions match unless FORCE_UPDATE=1
  - build_index.py generates index-v1.json inside repo/
"""
from __future__ import annotations

import asyncio
import os
import time
import traceback
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from scripts import fetch_apks, build_index  # type: ignore

# Ensure working directory is project root
ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)

app = FastAPI(title="F-Droid Forwarder Repo")

REPO_DIR = ROOT / "repo"
APPS_JSON = ROOT / "apps.json"

_last_update: float | None = None
_last_success: bool = False
_update_lock = asyncio.Lock()


def _now() -> float:
    return time.time()


async def run_update_cycle() -> bool:
    global _last_update, _last_success
    async with _update_lock:
        _last_update = _now()
        print("==== Update cycle start ====")
        success = True
        try:
            # Run fetch
            print("Running fetch_apks main() ...")
            rc_fetch = fetch_apks.main()
            if rc_fetch != 0:
                print(f"fetch_apks returned non-zero ({rc_fetch})")
                success = False
            # Run index build if fetch succeeded (still attempt index even if failed partially)
            print("Running build_index main() ...")
            rc_index = build_index.main()
            if rc_index != 0:
                print(f"build_index returned non-zero ({rc_index})")
                success = False
        except Exception:
            traceback.print_exc()
            success = False
        _last_success = success
        print("==== Update cycle end (success=%s) ====" % success)
        return success


async def background_updater():
    interval_hours = float(os.environ.get("UPDATE_INTERVAL_HOURS", "12"))
    interval_seconds = max(3600.0, interval_hours * 3600.0)  # minimum 1h safety
    # Initial run
    await run_update_cycle()
    while True:
        await asyncio.sleep(interval_seconds)
        await run_update_cycle()


@app.on_event("startup")
async def startup_event():
    # Basic validation
    if not APPS_JSON.exists():
        print("WARNING: apps.json not found. Fetch will likely fail.")
    REPO_DIR.mkdir(exist_ok=True)
    # Start background task
    asyncio.create_task(background_updater())


@app.get("/health")
async def health():
    return JSONResponse(
        {
            "lastUpdateTs": _last_update,
            "lastUpdateIso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(_last_update or 0)),
            "success": _last_success,
            "hasIndex": (REPO_DIR / "index-v1.json").exists(),
            "apkCount": len(list(REPO_DIR.glob("*.apk"))),
            "updateIntervalHours": os.environ.get("UPDATE_INTERVAL_HOURS", "12"),
        }
    )


# Mount /repo static directory
app.mount("/repo", StaticFiles(directory=REPO_DIR.as_posix()), name="repo")


# Convenience root endpoint
@app.get("/")
async def root():
    return {"message": "F-Droid Forwarder Repo server", "repoPath": "/repo"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("server:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), reload=False)
