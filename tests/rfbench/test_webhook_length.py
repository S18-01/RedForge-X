import importlib.util
import json
import pathlib
from unittest import mock

spec = importlib.util.spec_from_file_location("daily_alerts", pathlib.Path(__file__).parents[2] / "scripts" / "daily_alerts.py")
daily = importlib.util.module_from_spec(spec)
spec.loader.exec_module(daily)


def sent_body(text):
    with mock.patch.object(daily.urllib.request, "urlopen") as op:
        op.return_value.__enter__.return_value.status = 204
        daily.post_webhook("https://example.invalid/hook", text)
        return json.loads(op.call_args[0][0].data)


def test_long_message_is_shortened_for_discord():
    body = sent_body("x" * 5000)
    assert len(body["content"]) < 2000 and body["content"].endswith("full list.")
    assert body["text"] == body["content"]


def test_short_message_is_unchanged():
    assert sent_body("hello")["content"] == "hello"


def test_user_agent_is_not_the_python_default():
    with mock.patch.object(daily.urllib.request, "urlopen") as op:
        op.return_value.__enter__.return_value.status = 204
        daily.post_webhook("https://example.invalid/hook", "hi")
        req = op.call_args[0][0]
        assert req.get_header("User-agent", "").startswith("RedForgeX")
