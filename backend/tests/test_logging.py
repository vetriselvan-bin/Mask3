import logging

from app.core.logging import REDACTED, RedactingFilter, scrub


def test_scrub_removes_pii_shapes():
    text = "contact a.b@saffronbank.example PAN ABCDE0000F card 4111 1111 1111 1111 pw=hunter2"
    out = scrub(text)
    assert "saffronbank.example" not in out
    assert "ABCDE0000F" not in out
    assert "4111" not in out
    assert "hunter2" not in out


def test_scrub_connection_string_password():
    out = scrub("failed postgresql://maskx_reader:S3cretPw@127.0.0.1:55432/saffron_bank")
    assert "S3cretPw" not in out
    assert "maskx_reader" in out


def test_scrub_known_secret_values():
    assert "abcd1234zz" not in scrub("token abcd1234zz leaked", secrets=["abcd1234zz"])
    assert REDACTED in scrub("token abcd1234zz leaked", secrets=["abcd1234zz"])


def test_filter_applies_to_formatted_record():
    rec = logging.LogRecord("t", logging.INFO, __file__, 1, "user %s", ("x.y@bank.example",), None)
    RedactingFilter().filter(rec)
    assert "bank.example" not in rec.getMessage()
