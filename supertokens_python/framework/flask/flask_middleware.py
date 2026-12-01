# Copyright (c) 2021, VRAI Labs and/or its affiliates. All rights reserved.
#
# This software is licensed under the Apache License, Version 2.0 (the
# "License") as published by the Apache Software Foundation.
#
# You may not use this file except in compliance with the License. You may
# obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Optional, Union

from supertokens_python.async_to_sync_wrapper import sync
from supertokens_python.framework import BaseResponse
from supertokens_python.framework.flask.flask_request import FlaskRequest

if TYPE_CHECKING:
    from flask import Flask

    from supertokens_python.types.base import UserContext


def _request_user_context(request: FlaskRequest) -> UserContext:
    from supertokens_python.utils import default_user_context

    # The WSGI environment belongs to this request, even if an app context is reused.
    environ = request.request.environ
    key = "supertokens.user_context"
    if key not in environ:
        environ[key] = default_user_context(request)
    return environ[key]


class Middleware:
    def __init__(self, app: Flask):
        self.app = app
        self.set_before_after_request()
        self.set_error_handler()

    def set_before_after_request(self):
        app = self.app
        from flask.wrappers import Response

        from supertokens_python.framework.flask.flask_response import FlaskResponse
        from supertokens_python.supertokens import manage_session_post_response

        # There is an error in the typing provided by flask, so we ignore it
        # for now.
        @app.before_request  # type: ignore
        def _():
            from flask import request
            from flask.wrappers import Response

            from supertokens_python import Supertokens

            st = Supertokens.get_instance()

            request_ = FlaskRequest(request)
            response_ = FlaskResponse(Response())
            user_context = _request_user_context(request_)

            result: Union[BaseResponse, None] = sync(
                st.middleware(request_, response_, user_context)
            )

            if result is not None:
                if isinstance(result, FlaskResponse):
                    return result.response
                raise Exception("Should never come here")
            return None

        @app.after_request
        def _(response: Response):
            from flask import g, request

            response_ = FlaskResponse(response)
            if hasattr(g, "supertokens") and g.supertokens is not None:
                manage_session_post_response(
                    g.supertokens,
                    response_,
                    _request_user_context(FlaskRequest(request)),
                )

            return response_.response

        @app.teardown_request
        def _(_):
            from flask import g

            if hasattr(g, "supertokens"):
                # this is to ensure there are no shared objects between requests.
                # calling any other API with a shared request causes a security issue, resulting in unintentional
                # sign-ins. More on this here - https://github.com/supertokens/supertokens-python/issues/463
                g.pop("supertokens")

    def set_error_handler(self):
        app = self.app
        from flask import request

        from supertokens_python.exceptions import SuperTokensError

        @app.errorhandler(SuperTokensError)
        def _(error: Exception):
            from flask.wrappers import Response

            from supertokens_python import Supertokens
            from supertokens_python.framework.flask.flask_response import FlaskResponse

            st = Supertokens.get_instance()
            response = Response(json.dumps({}), mimetype="application/json", status=200)
            base_request = FlaskRequest(request)
            user_context = _request_user_context(base_request)

            result: Optional[BaseResponse] = sync(
                st.handle_supertokens_error(
                    base_request,
                    error,
                    FlaskResponse(response),
                    user_context,
                )
            )
            if result is not None:
                if not isinstance(result, FlaskResponse):
                    raise Exception("should never happen")

                return result.response
            raise Exception("Should never come here")
