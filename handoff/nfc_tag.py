"""NFC tag payload builder for NFT art / gaming items.

Builds an NDEF URI record (what Core NFC / Android NFC write to a tag) plus an
ERC-721-style metadata JSON. The tag carries ONLY a link/ID, never keys or secrets.

    python3 handoff/nfc_tag.py --name "Dragon" --image ipfs://CID/dragon.png \
        --base-url https://example.com/item --token-id 42 --out tag
"""
import argparse
import json
import os
import re
import sys
from urllib.parse import urlsplit

# NDEF URI identifier codes (NFC Forum URI RTD)
_PREFIXES = [(b"https://www.", 0x02), (b"http://www.", 0x01), (b"https://", 0x04), (b"http://", 0x03)]
# Typical NTAG213 user memory is 144 bytes
NTAG213_CAPACITY = 144
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def build_url(base_url: str, token_id: str) -> str:
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("base_url must be an http(s) URL")
    if not _TOKEN_RE.match(str(token_id)):
        raise ValueError("token_id must be 1-64 chars of [A-Za-z0-9_-]")
    return base_url.rstrip("/") + "/" + str(token_id)


def ndef_uri_message(url: str) -> bytes:
    """Single short NDEF URI record (MB|ME|SR, TNF=well-known, type 'U')."""
    raw = url.encode("utf-8")
    code = 0x00
    for prefix, c in _PREFIXES:
        if raw.startswith(prefix):
            code, raw = c, raw[len(prefix):]
            break
    payload = bytes([code]) + raw
    if len(payload) > 255:
        raise ValueError("URL too long for a short NDEF record")
    return bytes([0xD1, 0x01, len(payload), 0x55]) + payload


def tlv_wrap(message: bytes) -> bytes:
    """Type-2 tag NDEF TLV (what gets written to the tag memory)."""
    if len(message) >= 0xFF:
        raise ValueError("message too long for single-byte TLV")
    return bytes([0x03, len(message)]) + message + b"\xFE"


def metadata(name: str, image: str, description: str = "", attributes=None) -> dict:
    return {
        "name": name,
        "description": description,
        "image": image,
        "attributes": attributes or [],
    }


def build(name, image, base_url, token_id, description="", attributes=None, capacity=NTAG213_CAPACITY):
    url = build_url(base_url, token_id)
    tlv = tlv_wrap(ndef_uri_message(url))
    if len(tlv) > capacity:
        raise ValueError(f"payload {len(tlv)}B exceeds tag capacity {capacity}B")
    return {"url": url, "ndef_tlv": tlv, "metadata": metadata(name, image, description, attributes)}


def _main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Build NFC tag payload + NFT metadata")
    p.add_argument("--name", required=True)
    p.add_argument("--image", required=True)
    p.add_argument("--base-url", required=True)
    p.add_argument("--token-id", required=True)
    p.add_argument("--description", default="")
    p.add_argument("--out", required=True, help="output prefix: <out>.ndef and <out>.json")
    a = p.parse_args(argv)
    try:
        r = build(a.name, a.image, a.base_url, a.token_id, a.description)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    with open(a.out + ".ndef", "wb") as f:
        f.write(r["ndef_tlv"])
    with open(a.out + ".json", "w", encoding="utf-8") as f:
        json.dump(r["metadata"], f, ensure_ascii=False, indent=2)
    print(f"url={r['url']} ndef={len(r['ndef_tlv'])}B")
    return 0


if __name__ == "__main__":
    sys.exit(_main())
