import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own Malify data dir."""
    monkeypatch.setenv("MALIFY_HOME", str(tmp_path / "malify-home"))
    yield tmp_path


# The EICAR string is assembled at runtime so this repo never contains a file that
# other AV products would flag.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
