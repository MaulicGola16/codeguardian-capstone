import io
import json
import logging

from common.config import Settings, get_settings
from common.logging import JsonFormatter, McpSessionCloseFilter, mask_secrets, scan_id_var


def test_settings_defaults_without_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no .env file here
    s = Settings()
    assert s.chat_deployment == "chat"
    assert s.max_files == 200
    assert s.webhook_secret is None


def test_settings_read_environment(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MAX_FILES", "25")
    monkeypatch.setenv("WEBHOOK_SECRET", "not-a-real-secret")
    monkeypatch.setenv("PRGATE_A2A_URL", "http://pr-gate:8000")
    get_settings.cache_clear()
    s = get_settings()
    assert s.max_files == 25
    assert s.prgate_a2a_url == "http://pr-gate:8000"
    assert s.webhook_secret.get_secret_value() == "not-a-real-secret"
    assert "not-a-real-secret" not in repr(s)
    get_settings.cache_clear()


def test_mask_secrets_hides_common_credentials():
    token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    text = (
        f'token={token} DB_PASSWORD = "Sup3r-S3cret!" '
        "Authorization: Bearer abc.def.ghi AKIAABCDEFGHIJKLMNOP"
    )
    masked = mask_secrets(text)
    for secret in (token, "Sup3r-S3cret!", "abc.def.ghi", "AKIAABCDEFGHIJKLMNOP"):
        assert secret not in masked


def test_mask_secrets_keeps_code_that_reads_secrets():
    for code in (
        'DB_PASSWORD = os.environ["DB_PASSWORD"]',
        "api_key = get_api_key()",
        "token = settings.github_token",
        "password=hash_password(raw)",
    ):
        assert mask_secrets(code) == code
    assert mask_secrets("password=hunter2, user=bob") == "password=****, user=bob"
    assert mask_secrets("API_KEY = 'abc123'") == "API_KEY = '****'"
    jwt = "eyJhbGciOiJIUzI1NiJ9xyzxyzxyzxyzxyz.eyJzdWIiOiIxMjM0NTY3ODkwIn0abc.sig"
    assert jwt not in mask_secrets(f"token={jwt}")


def test_mask_secrets_leaves_normal_text_alone():
    text = "Scanned 12 files in 3.2s; 2 critical findings"
    assert mask_secrets(text) == text


def test_json_formatter_adds_scan_id_and_extras():
    logger = logging.getLogger("test.json")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.propagate = False
    token = scan_id_var.set("scan-123")
    try:
        logger.warning("api_key=topsecretvalue", extra={"tool": "bandit", "files": 3})
    finally:
        scan_id_var.reset(token)
        logger.removeHandler(handler)
    line = json.loads(stream.getvalue())
    assert line["scan_id"] == "scan-123"
    assert line["tool"] == "bandit" and line["files"] == 3
    assert "topsecretvalue" not in line["message"]


def _record(name, msg, exc):
    try:
        raise exc
    except Exception:
        import sys

        exc_info = sys.exc_info()
    return logging.LogRecord(name, logging.ERROR, __file__, 1, msg, None, exc_info)


def test_mcp_session_close_filter_drops_only_the_closed_stream_error():
    import anyio

    f = McpSessionCloseFilter()
    sse = "Error in standalone SSE writer"
    name = "mcp.server.streamable_http"
    assert not f.filter(_record(name, sse, anyio.ClosedResourceError()))
    assert f.filter(_record(name, sse, RuntimeError("boom")))
    assert f.filter(_record(name, "Error handling POST request", anyio.ClosedResourceError()))
    assert f.filter(_record("services.scanner", sse, anyio.ClosedResourceError()))
    plain = logging.LogRecord(name, logging.ERROR, __file__, 1, sse, None, None)
    assert f.filter(plain)
