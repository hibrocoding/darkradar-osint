"""Dark Radar free search — look up a domain, email address or username.

Usage: python check.py email user@example.com
"""
import sys

import requests

API = "https://api.darkradar.com/api/data"


def lookup(search_type: str, value: str) -> dict:
    r = requests.get(API, params={"searchType": search_type, "searchValue": value}, timeout=30)
    if r.status_code == 429:
        raise SystemExit("Daily limit reached for this IP address.")
    body = r.json()
    if not body.get("success"):
        raise SystemExit(body.get("message", f"HTTP {r.status_code}"))
    return body["data"]


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"domain", "email", "username"}:
        raise SystemExit("usage: python check.py <domain|email|username> <value>")
    data = lookup(sys.argv[1], sys.argv[2])
    if not data["found"]:
        print("No records found.")
    elif sys.argv[1] == "domain":
        print(f"Found: {data['range']} records, last seen {data['lastSeen']}")
    else:
        print(f"Found: last seen {data['lastSeen']}, family {data.get('stealerFamily') or 'unknown'}")
    print(f"Source: {data['source']['name']} ({data['source']['url']})")
