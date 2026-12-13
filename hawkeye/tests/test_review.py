from dashboard import review


def test_dismissal_survives_reconnect_and_retries(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "STATE_DIR", tmp_path)
    for _ in range(2):
        review.set_dismissed("batch-a", 4, True)
    assert review.dismissed_alerts("batch-a") == {4}
    assert review.dismissed_alerts("batch-b") == set()
    for _ in range(2):
        review.set_dismissed("batch-a", 4, False)
    assert review.dismissed_alerts("batch-a") == set()
