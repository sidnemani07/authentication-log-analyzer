import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from web_app import MAX_UPLOAD, Handler


@pytest.fixture(scope="module")
def base():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def call(url, data=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data)) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def test_home_and_health(base):
    assert call(base + "/")[0] == 200
    assert call(base + "/healthz")[0] == 200


def test_sample_has_all_three_detections(base):
    code, body = call(base + "/api/sample")
    d = json.loads(body)
    assert code == 200 and d["events"] > 0
    assert {f["detection"] for f in d["findings"]} == {"brute_force", "password_spray", "success_after_failures"}


def test_upload_csv(base):
    rows = ["timestamp,username,source_ip,result"]
    rows += [f"2026-11-08T09:0{i}:00,bob,10.0.0.9,failure" for i in range(6)]
    code, body = call(base + "/api/analyze?format=csv", "\n".join(rows).encode())
    assert code == 200
    assert json.loads(body)["findings"][0]["detection"] == "brute_force"


def test_bad_format_and_bad_json_rejected(base):
    assert call(base + "/api/analyze?format=exe", b"x")[0] == 400
    assert call(base + "/api/analyze?format=json", b"{not json")[0] == 400
    assert call(base + "/api/analyze?format=json", b'{"a": 1}')[0] == 400


def test_upload_too_large_rejected(base):
    assert call(base + "/api/analyze?format=csv", b"a" * (MAX_UPLOAD + 1))[0] == 413
