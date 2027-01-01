import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import evaluate_hunt_split as split
import evaluate_patch_behaviour as patches


def recorded(name: str) -> dict:
    return json.loads((ROOT / "docs" / "evidence" / name).read_text(encoding="utf-8"))


def test_hunt_split_matches_the_recorded_evidence():
    assert json.loads(json.dumps(split.evaluate())) == recorded("hunt-split.json")


def test_held_out_systems_and_days_never_reach_the_shared_baseline():
    logs = split.build()
    shared = split.baseline(logs, split.SEEN).decode()
    for name in split.NEW:
        assert split.System(name).account not in shared
    assert "temp-access" not in shared and "nightly-backup" not in shared


@pytest.mark.parametrize("case", sorted(patches.CONTRACTS))
def test_patch_keeps_its_contract(case):
    source = (ROOT / "corpus/llm_patches/claude-opus-5-6" / f"{case}.py").read_text("utf-8")
    assert patches.behaves(case, source) == (True, "")


@pytest.mark.parametrize("name", sorted(patches.CONTROLS))
def test_wrong_patch_is_rejected_by_running_it(name):
    ok, why = patches.behaves(*patches.CONTROLS[name])
    assert not ok and "AssertionError" in why


def test_lock_files_pin_every_direct_dependency():
    project = (ROOT / "pyproject.toml").read_text("utf-8").split("dependencies = [")[1]
    wanted = {re.match(r"[\w.-]+", n)[0].lower()
              for n in re.findall(r'^  "(.+?)",$', project.split("]\n")[0], re.MULTILINE)}
    for name in ("requirements.lock", "requirements-dev.lock"):
        text = (ROOT / name).read_text("utf-8")
        assert wanted <= set(re.findall(r"^([\w.-]+)==", text, re.MULTILINE)), name
        assert "--hash=sha256:" in text
