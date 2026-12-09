"""Exercise the real CLI through the public quickstart example."""
from pathlib import Path
import subprocess
import sys


def test_offline_demo_runs_pass_and_block():
    result = subprocess.run(
        [sys.executable, str(Path("examples/offline_demo.py"))],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "PASS: ordinary version upgrade (exit 0)" in result.stdout
    assert "BLOCK: new lifecycle script (exit 1)" in result.stdout
    assert "Rule: install-script-added (high)" in result.stdout
