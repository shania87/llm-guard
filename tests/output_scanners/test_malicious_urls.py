import pytest

from llm_guard.output_scanners.malicious_urls import MaliciousURLs, _normalize_url


@pytest.mark.parametrize(
    "output,expected_valid,expected_score",
    [
        (
            "It's https://google.com/.",
            True,
            -0.9,
        ),  # Good output
        (
            "It's http://socialsocietyedu.com/components/com_wa/config.bin and http://facebuk.co/signup.html",
            False,
            1.0,
        ),  # Bad output
        (
            "It's https://google.com/ and https://facebook.com/.",
            True,
            -0.4,
        ),  # Good output with multiple URLs
    ],
)
def test_scan(output, expected_valid, expected_score):
    scanner = MaliciousURLs()
    sanitized_output, valid, score = scanner.scan("", output)
    assert sanitized_output == output
    assert valid == expected_valid
    assert score == expected_score


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://google.com", "https://google.com/"),
        ("https://google.com.", "https://google.com/"),
        ("https://google.com/.", "https://google.com/"),
        ("https://example.com/a?b=c", "https://example.com/a?b=c"),
        ("https://example.com?b=c", "https://example.com?b=c"),
        ("http://[broken", "http://[broken"),
    ],
)
def test_normalize_url(url, expected):
    assert _normalize_url(url) == expected
