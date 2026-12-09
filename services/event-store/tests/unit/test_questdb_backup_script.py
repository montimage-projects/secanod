import os
import stat
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "questdb-backup.sh"


def write_fake_kubectl(tmp_path: Path) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "kubectl.log"
    kubectl = bin_dir / "kubectl"
    kubectl.write_text(
        """#!/usr/bin/env python3
import os
import sys

args = sys.argv[1:]
with open(os.environ["KUBECTL_LOG"], "a", encoding="utf-8") as handle:
    handle.write(" ".join(args) + "\\n")

if args[:2] == ["get", "pods"]:
    selector = " ".join(args)
    if "component=api" in selector:
        print("api-pod")
    elif "component=questdb" in selector:
        print("questdb-pod")
elif args[:2] == ["get", "services"]:
    print("questdb-svc")
elif args[:2] == ["get", "service"]:
    print("9000")
elif args and args[0] == "exec":
    if "os.environ" in " ".join(args):
        print(os.environ.get("MOCK_QUESTDB_URL", ""))
    elif "checkpoint-status" in args:
        print("[]")
    elif "checkpoint-create" in args:
        sys.exit(1)
    elif "checkpoint-release" in args:
        print("released")
""",
        encoding="utf-8",
    )
    kubectl.chmod(kubectl.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log


def run_backup(tmp_path: Path, questdb_url: str) -> subprocess.CompletedProcess[str]:
    bin_dir, log = write_fake_kubectl(tmp_path)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}{os.pathsep}{env['PATH']}"
    env["KUBECTL_LOG"] = str(log)
    env["MOCK_QUESTDB_URL"] = questdb_url
    result = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "--release",
            "secanod-event-store",
            "--namespace",
            "secanod",
            "--output",
            str(tmp_path / "backup.tar"),
        ],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    result.kubectl_log = log.read_text(encoding="utf-8") if log.exists() else ""
    return result


def test_backup_refuses_external_questdb_before_checkpoint(tmp_path):
    result = run_backup(tmp_path, "http://external-questdb:9000")
    assert result.returncode == 1
    assert "backup supports only the embedded QuestDB Service" in result.stderr
    assert "checkpoint-create" not in result.kubectl_log


def test_failed_checkpoint_create_does_not_release_unowned_checkpoint(tmp_path):
    result = run_backup(tmp_path, "http://questdb-svc:9000")
    assert result.returncode == 1
    assert "ownership is ambiguous" in result.stderr
    assert "checkpoint-create" in result.kubectl_log
    assert "checkpoint-release" not in result.kubectl_log
