"""Small fixed fixture. Ordinary complete successes reach each assert once."""
import os
import pytest

CASE = os.environ.get("KEELUME_REFERENCE_CASE", "success")
if CASE == "collection-error":
    raise RuntimeError("reference collection error")


@pytest.fixture
def values():
    if CASE == "setup-error":
        raise RuntimeError("reference setup error")
    if CASE == "skip":
        pytest.skip("reference skip")
    left = 99 if CASE in ("assertion-failure", "xfail") else 2
    yield left, 3, "keelume"
    if CASE == "teardown-error":
        raise RuntimeError("reference teardown error")


@pytest.mark.xfail(CASE in ("xfail", "xpass", "strict-xpass"), reason="reference expected failure", strict=CASE == "strict-xpass")
def test_arithmetic(values):
    left, right, _ = values
    assert left + right == 5
    assert left * right == 6


def test_text(values):
    _, _, text = values
    assert text.upper() == "KEELUME"
    assert text.startswith("kee")
    assert len(text) == 7
