import json
from collections.abc import Generator
from http import HTTPStatus
from unittest.mock import AsyncMock, patch

import pytest
from assertical.fixtures.postgres import generate_async_session
from cactus_runner.client import RunnerClientError
from cactus_schema.orchestrator import uri
from cactus_schema.runner import ManualAction, ManualActionSchema
from sqlalchemy import update

from cactus_orchestrator.api.sandbox import MANUAL_ACTION_SCHEMAS
from cactus_orchestrator.model import SANDBOX_TEST_PROCEDURE_ID, Run


@pytest.fixture
def mock_manual_action() -> Generator[AsyncMock, None, None]:
    with patch("cactus_orchestrator.api.sandbox.RunnerClient.manual_action", new_callable=AsyncMock) as m:
        yield m


async def mark_sandbox(pg_base_config, run_id: int) -> None:
    async with generate_async_session(pg_base_config) as session:
        await session.execute(
            update(Run).where(Run.run_id == run_id).values(is_sandbox=True, testprocedure_id=SANDBOX_TEST_PROCEDURE_ID)
        )
        await session.commit()


@pytest.mark.asyncio
async def test_get_sandbox_action_schema(client, pg_base_config, valid_jwt_user1):
    res = await client.get(uri.SandboxActionSchema, headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK
    actual = ManualActionSchema.from_list(res.json())
    assert actual == MANUAL_ACTION_SCHEMAS
    assert len(actual) > 0


@pytest.mark.asyncio
async def test_get_sandbox_action_schema_unauthorised(client, pg_base_config):
    res = await client.get(uri.SandboxActionSchema)
    assert res.status_code in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN)


ACTION_JSON = {"action_id": "enable-steps", "parameters": {"steps": ["step-1", "step-2"]}}


@pytest.mark.parametrize(
    "run_id, is_sandbox, expected_status",
    [
        (1, True, HTTPStatus.NO_CONTENT),  # initialised
        (8, True, HTTPStatus.NO_CONTENT),  # started
        (1, False, HTTPStatus.BAD_REQUEST),  # not a sandbox run
        (2, True, HTTPStatus.GONE),  # finalised
        (6, True, HTTPStatus.NOT_FOUND),  # belongs to another user
        (99, False, HTTPStatus.NOT_FOUND),
    ],
)
@pytest.mark.asyncio
async def test_execute_sandbox_action(
    client, pg_base_config, valid_jwt_user1, mock_manual_action: AsyncMock, run_id, is_sandbox, expected_status
):
    if is_sandbox:
        await mark_sandbox(pg_base_config, run_id)

    res = await client.post(
        uri.SandboxActionList.format(run_id=run_id),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=json.dumps(ACTION_JSON),
    )

    assert res.status_code == expected_status, res.text
    if expected_status == HTTPStatus.NO_CONTENT:
        mock_manual_action.assert_awaited_once()
        assert mock_manual_action.call_args.args[1] == ManualAction(
            action_id="enable-steps", parameters={"steps": ["step-1", "step-2"]}
        )
    else:
        mock_manual_action.assert_not_called()


@pytest.mark.parametrize(
    "parameters",
    [
        {"start": "2026-01-02T03:04:05+00:00", "duration_seconds": 300},
        {"opModExpLimW": 1.5, "setGradW": 100, "cancelled": True},
        {"opModExpLimW": 1, "cancelled": False},
        {"end_device_indexes": [1, 2], "values": [1.5, 2]},
        {},
    ],
)
@pytest.mark.asyncio
async def test_execute_sandbox_action_parameter_values_passed_through(
    client, pg_base_config, valid_jwt_user1, mock_manual_action: AsyncMock, parameters: dict
):
    """Parameter values must reach the runner unaltered (no bool -> int or float -> int coercion etc)"""
    await mark_sandbox(pg_base_config, 1)

    res = await client.post(
        uri.SandboxActionList.format(run_id=1),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=json.dumps({"action_id": "my-action", "parameters": parameters}),
    )

    assert res.status_code == HTTPStatus.NO_CONTENT, res.text
    sent: ManualAction = mock_manual_action.call_args.args[1]
    assert sent.parameters == parameters
    assert json.loads(sent.to_json())["parameters"] == parameters
    for k, v in parameters.items():
        assert type(sent.parameters[k]) is type(v)


@pytest.mark.parametrize(
    "body",
    [
        [ACTION_JSON],  # A list is no longer supported
        {"parameters": {}},  # missing action_id
        {"action_id": "enable-steps"},  # missing parameters
    ],
)
@pytest.mark.asyncio
async def test_execute_sandbox_action_bad_body(client, pg_base_config, valid_jwt_user1, mock_manual_action, body):
    await mark_sandbox(pg_base_config, 1)
    res = await client.post(
        uri.SandboxActionList.format(run_id=1),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=json.dumps(body),
    )
    assert res.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    mock_manual_action.assert_not_called()


@pytest.mark.parametrize(
    "error, expected_status",
    [
        (RunnerClientError("rejected", http_status_code=400, error_message="Unknown step"), HTTPStatus.BAD_REQUEST),
        (RunnerClientError("failed", http_status_code=409, error_message="Unknown step"), HTTPStatus.CONFLICT),
        (RunnerClientError("missing", http_status_code=404, error_message="No test"), HTTPStatus.INTERNAL_SERVER_ERROR),
        (RunnerClientError("boom", http_status_code=500, error_message="oops"), HTTPStatus.INTERNAL_SERVER_ERROR),
        (RunnerClientError("timeout"), HTTPStatus.INTERNAL_SERVER_ERROR),
        (Exception("unexpected"), HTTPStatus.INTERNAL_SERVER_ERROR),
    ],
)
@pytest.mark.asyncio
async def test_execute_sandbox_action_runner_error(
    client, pg_base_config, valid_jwt_user1, mock_manual_action: AsyncMock, error, expected_status
):
    await mark_sandbox(pg_base_config, 1)
    mock_manual_action.side_effect = error

    res = await client.post(
        uri.SandboxActionList.format(run_id=1),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=json.dumps(ACTION_JSON),
    )

    assert res.status_code == expected_status
    if expected_status in (HTTPStatus.BAD_REQUEST, HTTPStatus.CONFLICT):
        assert "Unknown step" in res.text
