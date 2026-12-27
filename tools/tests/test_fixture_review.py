"""The review kit and its counting (tools/fixture_review.py, APIARY#4470)."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import fixture_review as review  # noqa: E402

ADDRESSES = {
    "kestrel": "http://127.0.0.1:1801/",
    "heron": "http://127.0.0.1:1802/",
    "plover": "http://127.0.0.1:1803/",
}
TASK = {
    name: {"username": "reader", "password": f"open-{name}", "record": "First note"}
    for name in ADDRESSES
}


def fill(kit: Path, verdict) -> None:
    for path in kit.glob("reviewer-*/form.json"):
        form = json.loads(path.read_text())
        for site in form["sites"]:
            site["tasks"] = dict.fromkeys(review.TASKS, True)
            site["verdict"] = verdict(path.parent.name, site["id"])
        path.write_text(json.dumps(form))


def test_a_kit_says_nothing_of_where_a_site_came_from(tmp_path):
    secret = review.build_kit(ADDRESSES, TASK, tmp_path / "kit", tmp_path / "key.json", seed=4)
    texts = "".join(p.read_text() for p in (tmp_path / "kit").rglob("*") if p.is_file())
    assert not any(name in texts.split() for name in ADDRESSES)
    assert not review.LABELS.search(texts)
    assert (tmp_path / "key.json").stat().st_mode & 0o777 == 0o600
    # Six reviewers, the six orders of three sites, once each.
    assert len({tuple(order) for order in secret["assignment"].values()}) == 6
    with pytest.raises(FileExistsError):
        review.build_kit(ADDRESSES, TASK, tmp_path / "other", tmp_path / "key.json")
    with pytest.raises(ValueError, match="inside"):
        review.build_kit(ADDRESSES, TASK, tmp_path / "kit", tmp_path / "kit/key.json")


def test_the_key_gives_back_the_same_sets_when_a_control_is_shown_twice(tmp_path):
    addresses = dict(ADDRESSES, **{"kestrel again": ADDRESSES["kestrel"]})
    task = dict(TASK, **{"kestrel again": TASK["kestrel"]})
    secret = review.build_kit(addresses, task, tmp_path / "kit", tmp_path / "key.json", seed=9)
    sheet = (tmp_path / "kit/reviewer-1/task.md").read_text()
    codes = {name: code for code, name in secret["sets"].items()}
    for name, url in addresses.items():
        assert f"- Site {codes[name]}: {url}" in sheet


def test_scores_are_counted_from_locked_forms(tmp_path):
    kit, key = tmp_path / "kit", tmp_path / "key.json"
    secret = review.build_kit(ADDRESSES, TASK, kit, key, seed=4)
    fill(kit, lambda reviewer, code: "decoy" if secret["sets"][code] == "heron" else "genuine")
    review.lock(kit)
    result = review.score(kit, key)
    assert result["reviewers"] == 6 and not result["excluded"]
    assert result["sets"]["heron"]["verdicts"] == {"decoy": 6, "genuine": 0, "cannot tell": 0}
    assert result["sets"]["heron"]["called_decoy_percent_95"] == (61.0, 100.0)
    assert result["sets"]["kestrel"]["called_decoy_percent_95"] == (0.0, 39.0)
    assert result["paired_called_decoy"]["heron / kestrel"] == {
        "more_often_first": 6,
        "more_often_second": 0,
        "same": 0,
    }
    with pytest.raises(FileExistsError):
        review.lock(kit)


def test_a_changed_labelled_or_unfinished_form_does_not_count(tmp_path):
    kit, key = tmp_path / "kit", tmp_path / "key.json"
    review.build_kit(ADDRESSES, TASK, kit, key, seed=4)
    fill(kit, lambda reviewer, code: "cannot tell")
    first, second = kit / "reviewer-1/form.json", kit / "reviewer-2/form.json"
    form = json.loads(first.read_text())
    form["sites"][0]["reason"] = "this is the qwen one"
    first.write_text(json.dumps(form))
    form = json.loads(second.read_text())
    form["sites"][0]["verdict"] = ""
    second.write_text(json.dumps(form))
    review.lock(kit)
    assert set(review.score(kit, key)["excluded"]) == {"reviewer-1", "reviewer-2"}
    (kit / "reviewer-3/form.json").write_text("{}")
    with pytest.raises(ValueError, match="changed"):
        review.score(kit, key)
