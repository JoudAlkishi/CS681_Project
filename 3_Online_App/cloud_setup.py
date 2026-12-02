"""Prepare Node.js and Mermaid for the Linux hosting environment."""

import os
import subprocess
from pathlib import Path

import streamlit as st


PROJECT_DIR = Path(__file__).resolve().parent


def run_setup(command, environment):
    """Run an installation command and stop if it fails."""
    result = subprocess.run(
        command,
        cwd=PROJECT_DIR,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=300,
    )

    if result.returncode != 0:
        # Installation diagnostics are available in the hosting console.
        print(result.stdout)
        print(result.stderr)
        raise RuntimeError("A hosting dependency could not be installed.")


@st.cache_resource
def prepare_cloud():
    """Prepare dependencies once per app process; skip setup on Windows."""
    if os.name == "nt":
        return

    environment = os.environ.copy()
    runtime_dir = PROJECT_DIR / ".cloud-node"
    node_bin_dir = runtime_dir / "node_modules" / "node" / "bin"
    node_executable = node_bin_dir / "node"

    # Install a compatible Node.js runtime if it is not already available.
    if not node_executable.is_file():
        run_setup(
            [
                "npm",
                "install",
                "--prefix", str(runtime_dir),
                "--no-save",
                "--package-lock=false",
                "node@24",
            ],
            environment,
        )

    if not node_executable.is_file():
        raise RuntimeError("The hosting Node.js runtime was not found.")

    # Mermaid subprocesses must also use this Node.js runtime.
    environment["PATH"] = (
        str(node_bin_dir) + os.pathsep + environment.get("PATH", "")
    )
    os.environ["PATH"] = environment["PATH"]

    # Chromium is installed through packages.txt.
    # Skip package installation scripts, including browser downloads.
    environment["PUPPETEER_SKIP_DOWNLOAD"] = "true"

    run_setup(
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        environment,
    )

    mermaid_cli = PROJECT_DIR / "node_modules" / ".bin" / "mmdc"

    if not mermaid_cli.is_file():
        raise RuntimeError("Mermaid CLI was not installed.")