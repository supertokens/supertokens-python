from typing import Any, Dict, List
from unittest.mock import AsyncMock, Mock, patch

from flask import Flask, g, request
from supertokens_python import Supertokens
from supertokens_python.exceptions import SuperTokensError
from supertokens_python.framework.flask import Middleware


def test_hooks_share_context_only_within_one_request():
    app = Flask(__name__)
    Middleware(app)
    contexts: List[Dict[str, Any]] = []

    async def before(req: Any, response: Any, user_context: Dict[str, Any]):
        assert "path" not in user_context
        user_context["path"] = req.get_path()
        contexts.append(user_context)

    async def handle_error(
        req: Any, error: Any, response: Any, user_context: Dict[str, Any]
    ):
        assert user_context is contexts[-1]
        user_context["handled"] = True
        return response

    def after(response: Any, user_context: Dict[str, Any]):
        assert user_context is contexts[-1]
        assert user_context["path"] == request.base_url
        assert user_context.get("handled", False) == (request.path == "/error")

    def endpoint():
        g.supertokens = Mock(response_mutators=[after])
        if request.path == "/error":
            raise SuperTokensError("test")
        return "ok"

    app.add_url_rule("/ok", view_func=endpoint)
    app.add_url_rule("/error", view_func=endpoint)

    with patch.object(Supertokens, "get_instance") as get_instance:
        get_instance.return_value.middleware = AsyncMock(side_effect=before)
        get_instance.return_value.handle_supertokens_error = AsyncMock(
            side_effect=handle_error
        )
        with app.app_context():
            client = app.test_client()
            assert client.get("/ok").status_code == 200
            assert client.get("/error").status_code == 200
    assert contexts[0] is not contexts[1]
