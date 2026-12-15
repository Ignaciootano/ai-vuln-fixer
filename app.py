"""Tiny sample app that depends on requests, used as the target for vuln_fixer.py."""

import requests


def build_search_request(base_url, query):
    """Return a prepared GET request for a search query."""
    return requests.Request("GET", base_url, params={"q": query}).prepare()
