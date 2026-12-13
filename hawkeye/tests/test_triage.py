import pytest
from fastapi import HTTPException

from dashboard import review, api
from dashboard.analysis import parse_csv
from pipeline.ingest import ingest
from pipeline.triage import triage


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "STATE_DIR", tmp_path)


def test_review_history_conflict_and_recovery(isolated):
    request = api.Analysis(source="aws")
    key = api.analyze(request, "admin")["batch"]
    assert api.analyze(request, "admin")["batch"] == key
    assert len(review.batches()) == 1
    case = api.Review(status="False positive", note="Expected traffic", version=0)
    with pytest.raises(HTTPException) as err:
        api.save_review(key, 0, case, "viewer")
    assert err.value.status_code == 403
    for _ in range(2):
        api.save_review(key, 0, case, "admin")
    assert review.dismissed_alerts(key) == {0}
    assert len(review.history(key)[0]) == 1
    case.status = "Open"
    with pytest.raises(HTTPException) as err:
        api.save_review(key, 0, case, "admin")
    assert err.value.status_code == 409
    case.version = 1
    case.simulate = True
    api.save_review(key, 0, case, "admin")
    assert "Simulated" in review.history(key)[0][-1]["note"]
    assert not review.dismissed_alerts(key)


def test_label_independence():
    frame, _ = ingest(api.dataset(100))
    model = api.artifacts("baseline")
    first, evidence, report = triage(frame, model)
    assert report["policy"] == "Majority vote"
    assert evidence and all(v["votes"] >= 2 for v in evidence.values())
    frame["binary_label"] = 1 - frame.binary_label
    frame["label"] = "normal"
    second, _, _ = triage(frame, model)
    assert first.is_flagged.equals(second.is_flagged)
    assert first.severity.equals(second.severity)


def test_import_validation():
    with pytest.raises(ValueError):
        parse_csv(b"invalid,csv\n1,2")
    frame = parse_csv((api.ROOT / "data/aws_cloud_sample.csv").read_bytes(), True)
    frame.loc[0, "bytes_sent"] = -100
    with pytest.raises(ValueError):
        parse_csv(frame.to_csv(index=False).encode())
