import io
import unittest
from unittest.mock import patch

from reverse_forge.live_source_fetch import UpstreamFetchError, fetch_with_fallback


class FakeResponse:
    def __init__(self, body, content_type="text/plain", status=200, final_url="https://example.test/data"):
        self.body = body
        self.status = status
        self.headers = {"Content-Type": content_type}
        self.final_url = final_url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, limit=-1):
        return self.body[:limit] if limit >= 0 else self.body

    def geturl(self):
        return self.final_url


class LiveSourceFetchTests(unittest.TestCase):
    def test_vizier_error_votable_falls_back_to_secondary_mirror(self):
        responses = [
            FakeResponse(b"#INFO Error=database is not currently reachable\nQUERY_STATUS=ERROR", "application/x-votable+xml"),
            FakeResponse(b"Source\tPeriod\n123\t2.5\n", "text/tab-separated-values", final_url="https://mirror.example.test/data"),
        ]
        with patch("reverse_forge.live_source_fetch.urllib.request.urlopen", side_effect=responses) as opener:
            body, content_type, final_url = fetch_with_fallback(
                ["https://primary.example.test/data", "https://mirror.example.test/data"],
                "Morrow-test",
                retries_per_url=1,
                reject_markers=("QUERY_STATUS=ERROR", "database is not currently reachable", "#RESOURCE=\\n#Name:\\n#Title:"),
                reject_content_types=("application/x-votable+xml",),
                opener=opener,
                sleeper=lambda _: None,
            )
        self.assertIn(b"Source", body)
        self.assertIn("tab-separated", content_type)
        self.assertEqual(final_url, "https://mirror.example.test/data")
        self.assertEqual(opener.call_count, 2)

    def test_empty_vizier_table_falls_back_to_next_mirror(self):
        empty = b"#RESOURCE=\\n#Name:\\n#Title:\\n"
        valid = b"Source\\tPeriod\\n123\\t2.5\\n"
        responses = [
            FakeResponse(empty, "text/tab-separated-values"),
            FakeResponse(valid, "text/tab-separated-values", final_url="https://mirror.example.test/data"),
        ]
        with patch("reverse_forge.live_source_fetch.urllib.request.urlopen", side_effect=responses) as opener:
            body, _, final_url = fetch_with_fallback(
                ["https://primary.example.test/data", "https://mirror.example.test/data"],
                "Morrow-test",
                retries_per_url=1,
                reject_markers=("#RESOURCE=\\n#Name:\\n#Title:",),
                opener=opener,
                sleeper=lambda _: None,
            )
        self.assertIn(b"Source", body)
        self.assertEqual(final_url, "https://mirror.example.test/data")
        self.assertEqual(opener.call_count, 2)

    def test_rejects_non_https_sources(self):
        with self.assertRaisesRegex(UpstreamFetchError, "non_https_source_rejected"):
            fetch_with_fallback(["http://example.test/data"], "Morrow-test")

    def test_rejects_non_https_redirects(self):
        response = FakeResponse(b"data", final_url="http://downgrade.example.test/data")
        with patch("reverse_forge.live_source_fetch.urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(UpstreamFetchError, "non_https_redirect_rejected"):
                fetch_with_fallback(["https://example.test/data"], "Morrow-test", retries_per_url=1, sleeper=lambda _: None)

    def test_response_size_is_bounded(self):
        response = FakeResponse(b"x" * 20)
        with patch("reverse_forge.live_source_fetch.urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(UpstreamFetchError, "response_exceeds_limit"):
                fetch_with_fallback(["https://example.test/data"], "Morrow-test", retries_per_url=1, max_bytes=10, sleeper=lambda _: None)


if __name__ == "__main__":
    unittest.main()
