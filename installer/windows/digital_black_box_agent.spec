# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller specification for packaging the standalone Digital Black Box Windows Agent
into a clean single-file executable (`DigitalBlackBoxAgent.exe`).

Security guarantees:
- Excludes Flask web server, simulation engine, tests, `.env`, SQLite databases,
  and local device credential files.
- Never embeds secrets or customer configuration.
"""

import os

SPEC_DIR = os.path.dirname(os.path.abspath(SPEC))
REPO_ROOT = os.path.dirname(os.path.dirname(SPEC_DIR))
AGENT_SRC = os.path.join(os.path.dirname(SPEC_DIR), "agent_src")
SEARCH_ROOT = AGENT_SRC if os.path.isdir(os.path.join(AGENT_SRC, "agent")) else REPO_ROOT
LAUNCHER_SCRIPT = (
    os.path.join(AGENT_SRC, "agent_launcher.py")
    if os.path.isfile(os.path.join(AGENT_SRC, "agent_launcher.py"))
    else os.path.join(SPEC_DIR, "agent_launcher.py")
)

a = Analysis(
    [LAUNCHER_SCRIPT],
    pathex=[SEARCH_ROOT],
    binaries=[],
    datas=[],
    hiddenimports=[
        "psutil",
        "sqlite3",
        "agent.runner",
        "agent.collector",
        "agent.buffer",
        "agent.detector",
        "agent.aggregator",
        "agent.identity",
        "agent.credentials",
        "agent.sync_buffer",
        "agent.sync_worker",
        "agent.instance_lock",
        "cloud.config",
        "cloud.supabase_client",
        "database",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "flask",
        "werkzeug",
        "jinja2",
        "gunicorn",
        "waitress",
        "monitor",
        "analyzer",
        "tests",
        "tkinter",
        "unittest",
    ],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="DigitalBlackBoxAgent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)
