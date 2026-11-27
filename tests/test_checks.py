from pathlib import Path

from hardening.checks import FAIL, PASS, run_all, score

ROOT = Path(__file__).resolve().parent.parent / "samples"


def by_id():
    return {r.id: r for r in run_all(ROOT)}


def test_ssh_insecure_detected():
    r = by_id()
    assert r["SSH-001"].status == FAIL and r["SSH-002"].status == FAIL
    assert r["SSH-004"].status == FAIL and r["SSH-003"].status == PASS


def test_accounts():
    r = by_id()
    assert r["ACC-001"].status == FAIL and "toor" in r["ACC-001"].detail
    assert r["ACC-002"].status == FAIL and "guest" in r["ACC-002"].detail


def test_sysctl():
    r = by_id()
    assert r["NET-001"].status == FAIL and r["NET-002"].status == PASS and r["NET-005"].status == PASS


def test_score_range_and_empty_root(tmp_path):
    assert 0 <= score(run_all(ROOT)) < 60
    assert all(r.status != FAIL or r.id.startswith("SVC") for r in run_all(tmp_path))
