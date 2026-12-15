from app import build_search_request


def test_builds_search_url():
    req = build_search_request("https://example.com/search", "claims")
    assert req.method == "GET"
    assert req.url == "https://example.com/search?q=claims"
