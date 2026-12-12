"""
nfc_tag tests — pure python3:
    python3 handoff/tests/test_nfc_tag.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nfc_tag as nt  # noqa: E402


def _raises(fn, *a, **k):
    try:
        fn(*a, **k)
    except ValueError:
        return True
    return False


def run() -> int:
    # NDEF URI record: https:// is abbreviated to code 0x04
    msg = nt.ndef_uri_message("https://example.com/item/42")
    assert msg == bytes([0xD1, 0x01, 20, 0x55, 0x04]) + b"example.com/item/42", msg
    assert nt.tlv_wrap(msg) == b"\x03" + bytes([len(msg)]) + msg + b"\xFE"

    # https://www. gets its own, longer-prefix code
    assert nt.ndef_uri_message("https://www.a.io/1")[4] == 0x02

    # token id / scheme validation (no injection of path or query into the tag URL)
    assert _raises(nt.build_url, "https://x.io/i", "1/../2")
    assert _raises(nt.build_url, "ftp://x.io/i", "1")

    # capacity guard
    assert _raises(nt.build, "n", "i", "https://x.io/" + "a" * 200, "1")

    # CLI writes both files; tag holds only the link
    d = tempfile.mkdtemp()
    out = os.path.join(d, "tag")
    rc = nt._main(["--name", "Dragon", "--image", "ipfs://CID/d.png",
                   "--base-url", "https://x.io/item", "--token-id", "42", "--out", out])
    assert rc == 0
    assert open(out + ".ndef", "rb").read().endswith(b"x.io/item/42\xFE")
    assert '"name": "Dragon"' in open(out + ".json", encoding="utf-8").read()
    assert nt._main(["--name", "n", "--image", "i", "--base-url", "bad",
                     "--token-id", "1", "--out", out]) == 2

    print("✅ all passed (NDEF URI · TLV · validation · capacity · CLI)")
    return 0


if __name__ == "__main__":
    sys.exit(run())
