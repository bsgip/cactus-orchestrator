import dataclasses
from http import HTTPStatus

import pytest
from assertical.asserts.type import assert_list_type
from assertical.fake.generator import generate_class_instance
from assertical.fixtures.postgres import generate_async_session
from cactus_schema.orchestrator import (
    ComplianceRequestRequest,
    ComplianceRequestResponse,
    ComplianceRequestUpdateRequest,
    uri,
)
from sqlalchemy import update

from cactus_orchestrator.filestore import save_compliance_finalisation_report
from cactus_orchestrator.model import AuditChangeType, Run
from cactus_orchestrator.settings import get_current_settings
from tests.utils.audit import assert_audit_logs


@pytest.mark.parametrize(
    "compliance_request_id, stored_finalisation_id, stored_pdf_bytes, expected_status",
    [
        (1, 1, bytes([0, 99, 120, 4]), HTTPStatus.OK),
        (4, 2, bytes([0, 11, 1]), HTTPStatus.NOT_FOUND),  # Not visible to user 1
        (1, 1, None, HTTPStatus.NOT_FOUND),  # No PDF data
        (1, 2, b"123", HTTPStatus.NOT_FOUND),  # PDF data under a different finalisation record
        (1, 99, b"123", HTTPStatus.NOT_FOUND),  # PDF data under a different finalisation record
        (99, 1, b"123", HTTPStatus.NOT_FOUND),  # Request ID is wrong
    ],
)
@pytest.mark.asyncio
async def test_get_compliance_request_artifact(
    compliance_request_id: int,
    stored_finalisation_id: int,
    stored_pdf_bytes: bytes | None,
    expected_status: HTTPStatus,
    client,
    pg_compliance_config,
    valid_jwt_user1,
):
    # Arrange
    settings = get_current_settings()
    if stored_pdf_bytes is not None:
        save_compliance_finalisation_report(settings.file_store_path, stored_finalisation_id, stored_pdf_bytes)

    # Act
    res = await client.get(
        f"/compliance_request/{compliance_request_id}/artifact",
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        assert res.content == stored_pdf_bytes
        assert res.headers["content-type"] == "application/pdf"
        assert res.headers["content-disposition"] and "attachment; filename=" in res.headers["content-disposition"]
    else:
        assert res.headers["content-type"] == "application/json"
        assert "Not Found" in res.content.decode()


@pytest.mark.asyncio
async def test_get_compliance_requests_paginated(client, pg_compliance_config, valid_jwt_user1):
    # Act
    res = await client.get(uri.ComplianceRequestList, headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK

    data = res.json()
    assert isinstance(data, dict)
    assert "items" in data
    requests = [ComplianceRequestResponse.from_dict(i) for i in data["items"]]

    assert_list_type(ComplianceRequestResponse, requests, 2)


@pytest.mark.parametrize(
    "user_id, compliance_request_id, expected_status", [(2, 1, HTTPStatus.OK), (2, 2, HTTPStatus.OK)]
)
@pytest.mark.asyncio
async def test_get_compliance_request(
    user_id: int, compliance_request_id: int, expected_status: HTTPStatus, client, pg_compliance_config, valid_jwt_user1
):
    def user_id_to_jwt(id: int):
        if id == 2:
            return valid_jwt_user1
        raise ValueError()

    # Act
    res = await client.get(
        uri.ComplianceRequest.format(compliance_request_id=compliance_request_id),
        headers={"Authorization": f"Bearer {user_id_to_jwt(user_id)}"},
    )

    assert res.status_code == expected_status
    request = ComplianceRequestResponse.from_json(res.text)
    # 'from_json' can return lists but we know that this GET request should return just one compliance request
    assert not isinstance(request, list)
    assert request.compliance_request_id == compliance_request_id


@pytest.mark.asyncio
async def test_create_compliance_request(client, pg_compliance_config, valid_jwt_user1):
    # Arrange
    request_params = generate_class_instance(ComplianceRequestRequest)
    assert isinstance(request_params, ComplianceRequestRequest)

    # Act
    res = await client.post(
        uri.ComplianceRequestList,
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=request_params.to_json(),
    )

    assert res.status_code == HTTPStatus.CREATED
    request = ComplianceRequestResponse.from_json(res.text)
    # 'from_json' can return lists but we know that creating a compliance request can only return one
    # value
    assert not isinstance(request, list)

    assert request.compliance_request_id == 5
    # compare each field of values passed create (request_params) with the same values
    # return by POST (request)
    for field in dataclasses.fields(request_params):
        assert getattr(request_params, field.name) == getattr(request, field.name)

    await assert_audit_logs(pg_compliance_config, [(1, AuditChangeType.COMPLIANCE_REQUEST_CREATED, [5])])


@pytest.mark.asyncio
async def test_update_compliance_request(client, pg_compliance_config, valid_jwt_user1):
    # Arrange
    request_params = generate_class_instance(ComplianceRequestUpdateRequest)
    attrs_to_set_none = ["der_brand", "der_oem", "der_series", "der_white_labelled_models"]
    for attr in attrs_to_set_none:
        setattr(request_params, attr, None)

    assert isinstance(request_params, ComplianceRequestUpdateRequest)
    compliance_request_id = 1

    # Act
    res = await client.put(
        uri.ComplianceRequest.format(compliance_request_id=compliance_request_id),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        content=request_params.to_json(),
    )

    # Assert
    assert res.status_code == HTTPStatus.OK

    await assert_audit_logs(pg_compliance_config, [(1, AuditChangeType.COMPLIANCE_REQUEST_UPDATED, [1])])


@pytest.mark.parametrize("is_update", [True, False])
@pytest.mark.asyncio
async def test_create_update_compliance_request_rejects_sandbox_runs(
    client, pg_compliance_config, valid_jwt_user1, is_update: bool
):
    """Sandbox runs are ineligible for compliance"""
    async with generate_async_session(pg_compliance_config) as session:
        await session.execute(update(Run).where(Run.run_id == 3).values(is_sandbox=True))
        await session.commit()

    if is_update:
        res = await client.put(
            uri.ComplianceRequest.format(compliance_request_id=2),
            headers={"Authorization": f"Bearer {valid_jwt_user1}"},
            content=ComplianceRequestUpdateRequest(runs={1, 3}).to_json(),
        )
    else:
        request_params = generate_class_instance(ComplianceRequestRequest)
        request_params.runs = {1, 3}
        res = await client.post(
            uri.ComplianceRequestList,
            headers={"Authorization": f"Bearer {valid_jwt_user1}"},
            content=request_params.to_json(),
        )

    assert res.status_code == HTTPStatus.BAD_REQUEST
    assert "3" in res.text
    await assert_audit_logs(pg_compliance_config, [])


@pytest.mark.parametrize(
    "compliance_request_id, expected_status_code",
    [
        (1, HTTPStatus.BAD_REQUEST),  # Can't delete a compliance request that has been finalised
        (2, HTTPStatus.OK),
        (99, HTTPStatus.NOT_FOUND),
    ],
)
@pytest.mark.asyncio
async def test_delete_compliance_request(
    compliance_request_id: int, expected_status_code: HTTPStatus, client, pg_compliance_config, valid_jwt_user1
):
    # Act
    res = await client.delete(
        uri.ComplianceRequest.format(compliance_request_id=compliance_request_id),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )

    # Assert
    assert res.status_code == expected_status_code

    expected = [(1, AuditChangeType.COMPLIANCE_REQUEST_DELETED, [compliance_request_id])]
    await assert_audit_logs(pg_compliance_config, expected if expected_status_code == HTTPStatus.OK else [])


@pytest.mark.asyncio
async def test_delete_compliance_request_for_wrong_user(client, pg_compliance_config, valid_jwt_user2):
    # Arrange
    compliance_request_id = 1

    # Act
    res = await client.delete(
        uri.ComplianceRequest.format(compliance_request_id=compliance_request_id),
        headers={"Authorization": f"Bearer {valid_jwt_user2}"},
    )

    # Assert
    assert res.status_code == HTTPStatus.NOT_FOUND

    await assert_audit_logs(pg_compliance_config, [])
