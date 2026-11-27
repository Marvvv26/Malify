from malify import crash


def test_report_and_previous_crash(tmp_path):
    try:
        raise RuntimeError("boom")
    except RuntimeError as exc:
        p = crash.write_report(type(exc), exc, exc.__traceback__, data_dir=tmp_path)
    assert "RuntimeError: boom" in p.read_text()
    logs = crash.logs_dir(tmp_path)
    (logs / "fatal.log").write_text("=== session started 1 ===\nWindows fatal exception: access violation\n"
                                    "Current thread 0x1 (most recent call first):\n  File x.py\n"
                                    "=== session started 2 ===\n")
    first = crash.previous_crash(tmp_path)
    assert "access violation" in first and "RuntimeError: boom" in first
    assert crash.previous_crash(tmp_path) is None      # only shown once
    assert "github.com/Marvvv26/Malify/issues/new" in crash.github_issue_url("trace")


def test_clean_session_not_reported(tmp_path):
    logs = crash.logs_dir(tmp_path)
    (logs / "fatal.log").write_text("=== session started 1 ===\n=== clean exit ===\n=== session started 2 ===\n")
    assert crash.previous_crash(tmp_path) is None
