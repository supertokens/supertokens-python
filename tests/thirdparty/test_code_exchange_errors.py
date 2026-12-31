# Copyright (c) 2026, VRAI Labs and/or its affiliates. All rights reserved.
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
from typing import Any, Dict

import httpx
import respx
from pytest import mark, raises
from supertokens_python.recipe.thirdparty.provider import (
    Provider,
    ProviderClientConfig,
    ProviderConfig,
    ProviderInput,
    RedirectUriInfo,
)
from supertokens_python.recipe.thirdparty.providers.config_utils import (
    find_and_create_provider_instance,
)

pytestmark = mark.asyncio

TOKEN_ENDPOINTS = {
    "github": "https://github.com/login/oauth/access_token",
    "twitter": "https://api.twitter.com/2/oauth2/token",
}


async def get_provider(third_party_id: str) -> Provider:
    provider = await find_and_create_provider_instance(
        [
            ProviderInput(
                ProviderConfig(
                    third_party_id=third_party_id,
                    clients=[
                        ProviderClientConfig(client_id="client", client_secret="secret")
                    ],
                )
            )
        ],
        third_party_id,
        None,
        {},
    )
    assert provider is not None
    return provider


async def exchange(third_party_id: str, query_params: Dict[str, Any]) -> Dict[str, Any]:
    provider = await get_provider(third_party_id)
    return await provider.exchange_auth_code_for_oauth_tokens(
        RedirectUriInfo(
            redirect_uri_on_provider_dashboard="https://example.com/auth/callback",
            redirect_uri_query_params=query_params,
            pkce_code_verifier="verifier",
        ),
        {},
    )


@mark.parametrize("third_party_id", ["github", "twitter"])
async def test_code_exchange_returns_the_tokens(third_party_id: str):
    with respx.mock() as mocker:
        mocker.post(TOKEN_ENDPOINTS[third_party_id]).mock(
            return_value=httpx.Response(200, json={"access_token": "token"})
        )

        assert await exchange(third_party_id, {"code": "code"}) == {
            "access_token": "token"
        }


@mark.parametrize("third_party_id", ["github", "twitter"])
@mark.parametrize(
    "response",
    [
        httpx.Response(401, json={"error": "invalid_client"}),
        # GitHub reports errors with a 200
        httpx.Response(200, json={"error": "invalid_client"}),
        httpx.Response(502, text="invalid_client gateway page"),
    ],
    ids=["error-status", "error-with-200", "not-json"],
)
async def test_code_exchange_raises_the_error_of_the_provider(
    third_party_id: str, response: httpx.Response
):
    with respx.mock() as mocker:
        mocker.post(TOKEN_ENDPOINTS[third_party_id]).mock(return_value=response)

        with raises(
            Exception,
            match=f"Received response with status {response.status_code} and body .*invalid_client",
        ):
            await exchange(third_party_id, {"code": "code"})
