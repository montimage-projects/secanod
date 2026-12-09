import subprocess
import tarfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "questdb-restore.sh"


def test_restore_rejects_tar_without_questdb_db_before_touching_cluster(tmp_path):
    archive = tmp_path / "wrong.tar"
    payload = tmp_path / "payload.txt"
    payload.write_text("not a questdb root", encoding="utf-8")
    with tarfile.open(archive, "w") as tar:
        tar.add(payload, arcname="payload.txt")

    result = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "--release",
            "secanod-event-store",
            "--namespace",
            "secanod",
            "--backup",
            str(archive),
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 1
    assert "does not contain the required QuestDB db directory" in result.stderr
    assert "Scaling down" not in result.stderr
