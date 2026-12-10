import json
import uuid
from typing import Final

from integration._support.client import JSON_OBJECT, Gateway, Scenario, object_value, string_value
from integration._support.database import read_rows
from integration._support.wire import Reply, Request, wire_server
from pydantic import BaseModel, ConfigDict, JsonValue, TypeAdapter

_REDACTED: Final = "REDACTED_BY_LITELM"
_COLD_OPENAPI_SECONDS: Final = 120


class _AgentRead(BaseModel):
    model_config = ConfigDict(frozen=True)

    agent_id: str
    agent_name: str
    litellm_params: dict[str, JsonValue] | None
    static_headers: dict[str, str] | None


_AGENT_READS: Final = TypeAdapter(list[_AgentRead])


def _peer_card(url: str, name: str) -> dict[str, JsonValue]:
    return {
        "protocolVersion": "0.3",
        "name": name,
        "description": "Synthetic peer",
        "version": "1.0.0",
        "url": url + "/",
        "capabilities": {"streaming": False},
        "defaultInputModes": ["text"],
        "defaultOutputModes": ["text"],
        "skills": [],
    }


def _register_agent(gateway: Gateway, scenario: Scenario, name: str, url: str, secret: str) -> str:
    created: Final = gateway.request(
        "POST",
        "/v1/agents",
        {
            "agent_name": name,
            "agent_card_params": _peer_card(url, name),
            "litellm_params": {"api_key": secret, "cost_per_query": 0.1},
            "static_headers": {"Authorization": f"Bearer {secret}"},
        },
    )
    assert created.status_code == 200, created.text
    body: Final = JSON_OBJECT.validate_json(created.content)
    assert secret not in json.dumps(body["litellm_params"]), created.text
    identity: Final = string_value(body["agent_id"])

    def cleanup() -> None:
        deleted: Final = gateway.request("DELETE", f"/v1/agents/{identity}")
        assert deleted.status_code == 200, deleted.text
        assert read_rows('SELECT agent_id FROM "LiteLLM_AgentsTable" WHERE agent_id=%s', (identity,)) == []

    scenario.cleanups.callback(cleanup)
    return identity


def test_agent_reads_redact_credentials_filter_by_key_permission_and_keep_the_stored_credential_for_calls(
    gateway: Gateway,
) -> None:
    marker: Final = "agentread" + uuid.uuid4().hex[:12]
    secret: Final = "sk-agent-" + uuid.uuid4().hex

    def upstream(request: Request) -> Reply:
        if request.method == "GET":
            return Reply(body=json.dumps(_peer_card(wire.url, marker)).encode())
        body: Final = JSON_OBJECT.validate_json(request.body)
        return Reply(
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "kind": "message",
                        "role": "agent",
                        "messageId": "peer-message",
                        "parts": [{"kind": "text", "text": "authorized"}],
                    },
                }
            ).encode()
        )

    with wire_server(upstream) as wire, gateway.scenario() as scenario:
        visible: Final = _register_agent(gateway, scenario, marker + "-visible", wire.url, secret)
        hidden: Final = _register_agent(gateway, scenario, marker + "-hidden", wire.url, secret)
        restricted: Final = scenario.key(object_permission={"agents": [visible]})
        stored_params: Final = {"api_key": _REDACTED, "cost_per_query": 0.1}
        redacted_params: Final = {**stored_params, "is_public": False}

        listed: Final = gateway.client.get("/v1/agents", headers={"Authorization": f"Bearer {restricted}"})
        assert listed.status_code == 200, listed.text
        assert secret not in listed.text, listed.text
        assert [
            (agent.agent_id, agent.litellm_params, agent.static_headers)
            for agent in _AGENT_READS.validate_json(listed.content)
        ] == [(visible, redacted_params, None)], listed.text

        fetched: Final = gateway.client.get(f"/v1/agents/{visible}", headers={"Authorization": f"Bearer {restricted}"})
        assert fetched.status_code == 200, fetched.text
        assert secret not in fetched.text, fetched.text
        read: Final = _AgentRead.model_validate_json(fetched.content)
        assert (read.agent_id, read.static_headers) == (visible, None), fetched.text
        assert read.litellm_params in (stored_params, redacted_params), fetched.text

        refused: Final = gateway.client.get(f"/v1/agents/{hidden}", headers={"Authorization": f"Bearer {restricted}"})
        assert (refused.status_code, refused.json()) == (
            403,
            {"detail": f"Agent '{hidden}' is not allowed for your key/team. Contact proxy admin for access."},
        ), refused.text

        admin_list: Final = gateway.request("GET", "/v1/agents")
        assert admin_list.status_code == 200, admin_list.text
        admin_rows: Final = {
            agent.agent_id: agent.litellm_params
            for agent in _AGENT_READS.validate_json(admin_list.content)
            if agent.agent_id in (visible, hidden)
        }
        assert admin_rows == {visible: redacted_params, hidden: redacted_params}, admin_list.text

        stored: Final = read_rows(
            "SELECT litellm_params->>'api_key' AS api_key FROM \"LiteLLM_AgentsTable\" WHERE agent_id=%s", (visible,)
        )
        assert stored == [{"api_key": secret}], stored

        invoked: Final = gateway.client.post(
            f"/a2a/{visible}",
            headers={"Authorization": f"Bearer {restricted}"},
            json={
                "jsonrpc": "2.0",
                "id": marker,
                "method": "message/send",
                "params": {
                    "message": {
                        "kind": "message",
                        "role": "user",
                        "messageId": marker + "-in",
                        "parts": [{"kind": "text", "text": "ping"}],
                    }
                },
            },
        )
        assert invoked.status_code == 200, invoked.text
        assert invoked.json()["result"]["parts"] == [{"kind": "text", "text": "authorized"}], invoked.text
        posts: Final = tuple(item for item in wire.drain() if item.method == "POST")
        assert [post.headers["authorization"] for post in posts] == [f"Bearer {secret}"], posts


def test_admin_agent_lifecycle_keeps_identity_across_put_and_patch(gateway: Gateway) -> None:
    name: Final = "agent-contract-" + uuid.uuid4().hex
    card: Final = _peer_card("https://example.invalid", name)
    with gateway.scenario() as scenario:
        team_id: Final = scenario.team()
        team_key: Final = scenario.key(team_id=team_id)
        create: Final = {"agent_name": name, "agent_card_params": card, "rpm_limit": 10}
        denied: Final = gateway.request("POST", "/v1/agents", create, key=team_key)
        assert denied.status_code == 403, denied.text

        created: Final = gateway.post("/v1/agents", create)
        agent_id: Final = string_value(created["agent_id"])
        path: Final = f"/v1/agents/{agent_id}"

        def cleanup() -> None:
            response: Final = gateway.request("DELETE", path)
            assert response.status_code in (200, 404), response.text

        scenario.cleanups.callback(cleanup)
        assert (created["agent_name"], created["rpm_limit"]) == (name, 10)

        duplicate: Final = gateway.request("POST", "/v1/agents", create)
        assert duplicate.status_code == 400, duplicate.text

        replaced_card: Final = {**card, "description": "Replaced by PUT"}
        replaced: Final = gateway.request("PUT", path, {"agent_name": name, "agent_card_params": replaced_card})
        assert replaced.status_code == 200, replaced.text
        after_replace: Final = gateway.get(path)
        assert object_value(after_replace["agent_card_params"])["description"] == replaced_card["description"]

        unnamed_put: Final = gateway.request("PUT", path, {"tpm_limit": 500})
        assert unnamed_put.status_code == 422, unnamed_put.text
        partial_put: Final = gateway.request("PUT", path, {"agent_name": name, "tpm_limit": 500})
        assert partial_put.status_code == 200, partial_put.text
        after_put: Final = gateway.get(path)
        assert (after_put["rpm_limit"], after_put["tpm_limit"]) == (10, 500), after_put

        patched_card: Final = {**card, "description": "Updated by Terraform"}
        patched: Final = gateway.request("PATCH", path, {"agent_name": name, "agent_card_params": patched_card})
        assert patched.status_code == 200, patched.text
        after_card_patch: Final = gateway.get(path)
        assert object_value(after_card_patch["agent_card_params"])["description"] == patched_card["description"]

        rate_patch: Final = gateway.request("PATCH", path, {"rpm_limit": 20})
        assert rate_patch.status_code == 200, rate_patch.text

        fetched: Final = gateway.get(path)
        assert (fetched["agent_id"], fetched["agent_name"], fetched["rpm_limit"], fetched["tpm_limit"]) == (
            agent_id,
            name,
            20,
            500,
        )
        assert object_value(fetched["agent_card_params"])["description"] == patched_card["description"]

        deleted: Final = gateway.request("DELETE", path)
        assert (deleted.status_code, deleted.json()) == (200, {"message": f"Agent {agent_id} deleted successfully"})
        assert gateway.rows('SELECT agent_id FROM "LiteLLM_AgentsTable" WHERE agent_id = %s', (agent_id,)) == []
        missing: Final = gateway.request("GET", path)
        assert missing.status_code == 404, missing.text


def test_shipping_proxy_does_not_mount_change_requests(gateway: Gateway) -> None:
    schema: Final = gateway.client.get(
        "/openapi.json", headers={"Authorization": f"Bearer {gateway.key}"}, timeout=_COLD_OPENAPI_SECONDS
    )
    assert schema.status_code == 200, schema.text
    paths: Final = object_value(JSON_OBJECT.validate_json(schema.content)["paths"])
    assert "/v1/agents" in paths
    assert not any(path.startswith("/v1/change_requests") for path in paths), paths.keys()

    for method, response in (
        ("GET", gateway.request("GET", "/v1/change_requests")),
        ("POST", gateway.request("POST", "/v1/change_requests")),
    ):
        assert response.status_code == 404, (method, response.text)
        assert JSON_OBJECT.validate_json(response.content) == {"detail": "Not Found"}, method
