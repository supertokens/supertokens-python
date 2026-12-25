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
from flask import Flask
from supertokens_python.framework.flask.flask_response import FlaskResponse
from werkzeug.wrappers import Response


def _set_cookies(response: Response):
    return response.headers.getlist("Set-Cookie")


def test_setting_the_same_cookie_twice_leaves_one_header():
    # Flask appends a Set-Cookie header per call, so before this fix the response
    # carried both the first and the second sAccessToken and the browser kept
    # whichever it read first.
    response = FlaskResponse(Response())
    response.set_cookie("sAccessToken", "first", expires=0)
    response.set_cookie("sAccessToken", "second", expires=0)

    cookies = _set_cookies(response.response)
    assert len(cookies) == 1
    assert cookies[0].startswith("sAccessToken=second")


def test_setting_two_different_cookies_keeps_both():
    response = FlaskResponse(Response())
    response.set_cookie("sAccessToken", "access", expires=0)
    response.set_cookie("sRefreshToken", "refresh", expires=0)

    cookies = _set_cookies(response.response)
    names = sorted(cookie.split("=", 1)[0] for cookie in cookies)
    assert names == ["sAccessToken", "sRefreshToken"]


def test_replacing_a_cookie_leaves_the_other_cookies_untouched():
    response = FlaskResponse(Response())
    response.set_cookie("sRefreshToken", "refresh", expires=0)
    response.set_cookie("sAccessToken", "first", expires=0)
    response.set_cookie("sAccessToken", "second", expires=0)

    cookies = _set_cookies(response.response)
    assert len(cookies) == 2
    assert any(cookie.startswith("sRefreshToken=refresh") for cookie in cookies)
    assert any(cookie.startswith("sAccessToken=second") for cookie in cookies)


def test_a_cookie_set_through_a_flask_app_is_replaced_too():
    app = Flask(__name__)
    with app.test_request_context():
        response = FlaskResponse(Response())
        response.set_cookie("sAccessToken", "first", expires=0)
        response.set_cookie("sAccessToken", "second", expires=0)

    cookies = _set_cookies(response.response)
    assert len(cookies) == 1
    assert cookies[0].startswith("sAccessToken=second")
