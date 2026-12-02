import io
import os
import zipfile
from collections.abc import Generator
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from unittest.mock import AsyncMock, Mock, patch

import pytest
from assertical.asserts.type import assert_list_type
from assertical.fake.generator import generate_class_instance
from assertical.fixtures.postgres import generate_async_session
from cactus_schema.orchestrator import (
    HEADER_GROUP_ID,
    HEADER_GROUP_NAME,
    HEADER_RUN_ID,
    HEADER_TEST_ID,
    HEADER_USER_NAME,
    ComplianceRequestResponse,
    ComplianceRequestUpdateRequest,
    ProceedResponse,
    RunGroupResponse,
    RunResponse,
    TestProcedureRunSummaryResponse,
    UserWithRunGroupsResponse,
)
from cactus_schema.runner import ManualAction, ManualActionLog, RunnerStatus
from cactus_test_definitions.client import TestProcedureId
from fastapi.routing import iter_route_contexts
from httpx import AsyncClient
from sqlalchemy import update

from cactus_orchestrator.filestore import REPORT_FILE_NAME, save_compliance_finalisation_report
from cactus_orchestrator.main import generate_app
from cactus_orchestrator.model import AuditChangeType, Run, User
from cactus_orchestrator.settings import get_current_settings
from tests.utils.audit import assert_audit_logs
from tests.utils.filestore import load_file_store_for_test
from tests.utils.pdf import assert_pdf_file
from tests.utils.runner import create_runner_finalisation_zip


@dataclass
class MockedPod:
    # Podman lifecycle
    create_pod_run: AsyncMock
    destroy_pod_resources: AsyncMock
    ensure_images: AsyncMock

    # Runner client
    init: Mock
    start: Mock
    finalize: Mock
    status: Mock
    health: Mock
    last_interaction: Mock
    list_requests: Mock
    get_request: Mock
    proceed: Mock


@pytest.fixture
def mocked_pod() -> Generator[MockedPod, None, None]:
    with (
        patch("cactus_orchestrator.api.run.create_pod_run", new_callable=AsyncMock) as mock_create_pod_run,
        patch(
            "cactus_orchestrator.api.run.destroy_pod_resources", new_callable=AsyncMock
        ) as mock_destroy_pod_resources,
        patch("cactus_orchestrator.api.run.ensure_images", new_callable=AsyncMock) as mock_ensure_images,
        patch("cactus_orchestrator.api.run.RunnerClient.initialise") as init,
        patch("cactus_orchestrator.api.run.RunnerClient.start") as start,
        patch("cactus_orchestrator.api.run.RunnerClient.finalize") as finalize,
        patch("cactus_orchestrator.api.run.RunnerClient.status") as status,
        patch("cactus_orchestrator.api.run.RunnerClient.last_interaction") as last_interaction,
        patch("cactus_orchestrator.api.run.RunnerClient.health") as health,
        patch("cactus_orchestrator.api.run.RunnerClient.list_requests") as list_requests,
        patch("cactus_orchestrator.api.run.RunnerClient.get_request") as get_request,
        patch("cactus_orchestrator.api.run.RunnerClient.proceed") as proceed,
    ):
        # create_pod_run returns pod_name
        async def create_pod_run_side_effect(podman_socket: str, images, resources, routes, pki=None, log_driver=None):
            return resources.pod_name

        mock_create_pod_run.side_effect = create_pod_run_side_effect

        yield MockedPod(
            create_pod_run=mock_create_pod_run,
            destroy_pod_resources=mock_destroy_pod_resources,
            ensure_images=mock_ensure_images,
            init=init,
            start=start,
            finalize=finalize,
            status=status,
            last_interaction=last_interaction,
            health=health,
            list_requests=list_requests,
            get_request=get_request,
            proceed=proceed,
        )


@pytest.mark.asyncio
async def test_get_test_user_list_populated(pg_base_config, client, valid_jwt_admin1):
    """Basic test checking that we can fetch list of users."""
    # Act
    res = await client.get("/admin/users", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == HTTPStatus.OK

    run_summary = UserWithRunGroupsResponse.from_json(res.text)
    assert_list_type(UserWithRunGroupsResponse, run_summary, count=3)


@pytest.fixture(scope="session")
def admin_endpoints() -> list[str]:
    app = generate_app(get_current_settings())
    paths = []
    # The values of the path parameters don't matter.
    # We only need an properly constructed URL to test whether the route is authorised
    path_parameters = {"{run_group_id}": "1", "{run_id}": "1"}

    # FastAPI now lazily wraps included routers - iter_route_contexts flattens them into concrete routes
    for route in iter_route_contexts(app.routes):
        path = route.path
        if path is not None and path.startswith("/admin"):
            for match, replacement in path_parameters.items():
                if match in path:
                    path = path.replace(match, replacement)
            paths.append(path)

    return paths


@pytest.mark.asyncio
async def test_get_admin_endpoint_not_authorised_for_nonadmin(admin_endpoints: list[str], client, valid_jwt_user1):
    """Verifies that jwt must have admin privileges to access admin endpoints"""

    for endpoint in admin_endpoints:
        # Act
        res = await client.get(endpoint, headers={"Authorization": f"Bearer {valid_jwt_user1}"})

        # Assert
        assert res.status_code == HTTPStatus.UNAUTHORIZED, endpoint


@pytest.mark.asyncio
async def test_admin_get_users(client, pg_base_config, valid_jwt_admin1):

    # Act
    res = await client.get("/admin/users", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == HTTPStatus.OK
    items = UserWithRunGroupsResponse.from_json(res.text)
    assert_list_type(UserWithRunGroupsResponse, items, count=3)  # 3 users registered in pg_base_config
    run_group_count = [None, 2, 1, 0]
    for item in items:
        if item.name:
            assert item.name == f"user{item.user_id}@cactus.example.com"
        assert item.subject_id == f"user{item.user_id}"
        assert len(item.run_groups) == run_group_count[item.user_id]


@pytest.mark.parametrize(
    "run_group_id, expected_id_counts",
    [
        (
            1,
            [
                (TestProcedureId.ALL_01, 2),
                (TestProcedureId.ALL_02, 1),
                (TestProcedureId.ALL_03, 1),
                (TestProcedureId.ALL_04, 1),
                (TestProcedureId.ALL_05, 1),
            ],
        ),
        (
            2,
            [
                (TestProcedureId.ALL_01, 1),
            ],
        ),
        (
            3,
            [
                (TestProcedureId.GEN_02, 1),
            ],
        ),
        (99, None),
    ],
)
@pytest.mark.asyncio
async def test_admin_procedure_run_summaries_for_group(
    client, pg_base_config, valid_jwt_admin1, run_group_id, expected_id_counts
):
    """Test retrieving procedure run summaries"""

    # Act
    res = await client.get(
        f"/admin/procedure_runs/{run_group_id}", headers={"Authorization": f"Bearer {valid_jwt_admin1}"}
    )

    # Assert
    if expected_id_counts is None:
        assert res.status_code == HTTPStatus.NOT_FOUND
    else:
        assert res.status_code == HTTPStatus.OK

        items = TestProcedureRunSummaryResponse.from_json(res.text)
        assert_list_type(TestProcedureRunSummaryResponse, items)
        assert len(items) > 10, (
            "Not every test is visible to every version (RunGroup) "
            "but there should be more tests than records in the DB"
        )
        counts_by_procedure_id = {procedure: count for procedure, count in expected_id_counts}

        assert all(i.category for i in items), "Should not be empty"
        assert all(i.description for i in items), "Should not be empty"

        for summary in items:
            assert summary.run_count == counts_by_procedure_id.get(summary.test_procedure_id, 0)


@pytest.mark.asyncio
@pytest.mark.parametrize("run_group_id, run_groups, run_counts", [(1, [1, 2], [6, 1]), (3, [3], [1])])
async def test_get_groups_paginated(
    run_group_id: int, run_groups: list[int], run_counts: list[int], client, pg_base_config, valid_jwt_admin1
):
    """Can run groups be fetched for a specific user"""

    # Act
    res = await client.get(
        f"/admin/run_group?run_group_id={run_group_id}", headers={"Authorization": f"Bearer {valid_jwt_admin1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.OK

    items = RunGroupResponse.from_list(res.json()["items"])
    for i, item in enumerate(items):
        assert item.run_group_id == run_groups[i]
        assert item.total_runs == run_counts[i]


@pytest.mark.parametrize(
    "run_group_id, procedure, expected_run_ids",
    [
        (1, TestProcedureId.ALL_01, [2, 1]),
        (2, TestProcedureId.ALL_01, [5]),
        (1, TestProcedureId.ALL_02, [3]),
        (1, TestProcedureId.ALL_20, []),
        (3, TestProcedureId.GEN_02, [6]),
        (99, TestProcedureId.ALL_01, None),
    ],
)
@pytest.mark.asyncio
async def test_admin_get_runs_for_procedure_in_group(
    client,
    pg_base_config,
    valid_jwt_admin1,
    run_group_id: int,
    procedure: TestProcedureId,
    expected_run_ids: list[int] | None,
):
    """Test retrieving paginated user runs (underneath a procedure)"""

    # Act
    res = await client.get(
        f"/admin/procedure_runs/{run_group_id}/{procedure.value}",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
    )

    # Assert
    if expected_run_ids is None:
        assert res.status_code == HTTPStatus.NOT_FOUND
    else:
        assert res.status_code == HTTPStatus.OK
        data = res.json()
        assert isinstance(data, dict)
        assert "items" in data
        assert len(data["items"]) == len(expected_run_ids)
        assert expected_run_ids == [d["run_id"] for d in data["items"]]


@pytest.mark.parametrize(
    "run_group_id, finalised, expected_run_ids",
    [(1, None, [8, 7, 4, 3, 2, 1]), (1, True, [7, 4, 3, 2]), (1, False, [8, 1]), (2, None, [5]), (3, None, [6])],
)
@pytest.mark.asyncio
async def test_admin_get_group_runs_paginated(
    client,
    pg_base_config,
    valid_jwt_admin1,
    run_group_id: int,
    finalised: bool | None,
    expected_run_ids: list[int] | None,
):
    """Test retrieving paginated user runs"""

    params = {}
    if finalised is not None:
        params["finalised"] = finalised

    # Act
    res = await client.get(
        f"/admin/run_group/{run_group_id}/run", params=params, headers={"Authorization": f"Bearer {valid_jwt_admin1}"}
    )

    # Assert
    if expected_run_ids is None:
        assert res.status_code == HTTPStatus.FORBIDDEN
    else:
        assert res.status_code == HTTPStatus.OK
        data = res.json()
        assert isinstance(data, dict)
        assert "items" in data
        assert expected_run_ids == [i["run_id"] for i in data["items"]]


@pytest.mark.parametrize(
    "run_id, expected_status",
    [
        (1, HTTPStatus.OK),
        (5, HTTPStatus.OK),
        (8, HTTPStatus.OK),
        (2, HTTPStatus.GONE),
        (6, HTTPStatus.OK),
        (9, HTTPStatus.NOT_FOUND),
        (99, HTTPStatus.NOT_FOUND),
    ],
)
async def test_admin_get_run_status(
    mocked_pod: MockedPod, client, pg_base_config, valid_jwt_admin1, run_id, expected_status
):
    """Does fetching the run status work under success conditions"""

    # Act
    status_response_data = generate_class_instance(
        RunnerStatus,
        generate_relationships=True,
        step_status={},
        # assertical can't generate ManualAction.parameters (dict[str, Any]) so this is set explicitly
        manual_action_history=[
            ManualActionLog(
                action=ManualAction(action_id="enable-steps", parameters={"steps": ["a"], "flag": True}),
                executed_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
                error=None,
            )
        ],
    )
    mocked_pod.status.return_value = status_response_data

    res = await client.get(f"/admin/run/{run_id}/status", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_status = RunnerStatus.from_dict(res.json())
        assert actual_status == status_response_data
        mocked_pod.status.assert_called_once()
    else:
        mocked_pod.status.assert_not_called()


@pytest.mark.parametrize(
    "run_id, handled, expected_status",
    [
        (1, True, HTTPStatus.OK),
        (1, False, HTTPStatus.OK),
        (5, True, HTTPStatus.OK),
        (5, False, HTTPStatus.OK),
        (2, None, HTTPStatus.GONE),
        (99, None, HTTPStatus.NOT_FOUND),
    ],
)
@pytest.mark.asyncio
async def test_admin_proceed_proxy(
    mocked_pod: MockedPod, client, pg_base_config, valid_jwt_admin1, valid_jwt_user1, run_id, handled, expected_status
):
    # Arrange
    expected_proceed_data = ProceedResponse(handled=handled)
    mocked_pod.proceed.return_value = expected_proceed_data

    # Act
    res = await client.get(f"/admin/run/{run_id}/proceed", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_proceed_data = ProceedResponse.from_json(res.text)
        assert actual_proceed_data == expected_proceed_data
        mocked_pod.proceed.assert_called_once()
    else:
        mocked_pod.proceed.assert_not_called()

    # Non-admin must be rejected
    mocked_pod.proceed.reset_mock()
    non_admin_res = await client.get(
        f"/admin/run/{run_id}/proceed", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert non_admin_res.status_code == HTTPStatus.UNAUTHORIZED
    mocked_pod.proceed.assert_not_called()


@pytest.mark.parametrize(
    "run_id, expected_status",
    [(1, HTTPStatus.OK), (7, HTTPStatus.OK), (5, HTTPStatus.OK), (6, HTTPStatus.OK), (99, HTTPStatus.NOT_FOUND)],
)
@pytest.mark.asyncio
async def test_admin_get_individual_run(client, pg_base_config, valid_jwt_admin1, run_id, expected_status):
    """Test fetching a single run by ID"""

    # Act
    res = await client.get(f"/admin/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        run_response = RunResponse.from_json(res.text)
        assert run_response.run_id == run_id
        assert run_response.test_url


@pytest.mark.parametrize("run_group_id", [1, 2, 3])
@pytest.mark.asyncio
async def test_admin_get_procedure_run_summaries_for_group(client, pg_base_config, valid_jwt_admin1, run_group_id: int):

    # Act
    res = await client.get(
        f"/admin/procedure_runs/{run_group_id}", headers={"Authorization": f"Bearer {valid_jwt_admin1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.OK
    run_summary = TestProcedureRunSummaryResponse.from_json(res.text)
    assert_list_type(TestProcedureRunSummaryResponse, run_summary)


@pytest.mark.parametrize(
    "run_id, has_finalisation_data, has_reporting_data, has_existing_report, expected_status, expect_generation, expected_headers",  # noqa: E501
    [
        (1, False, False, False, HTTPStatus.NOT_FOUND, False, None),  # no run data
        (1, True, True, False, HTTPStatus.OK, True, ("user1@cactus.example.com", "ALL-01", "name-1", "1")),
        (1, True, True, True, HTTPStatus.OK, False, ("user1@cactus.example.com", "ALL-01", "name-1", "1")),
        (5, True, False, False, HTTPStatus.OK, False, ("user1@cactus.example.com", "ALL-01", "name-2", "2")),
        (6, True, True, False, HTTPStatus.OK, True, ("user2@cactus.example.com", "GEN-02", "name-3", "3")),
        (99, True, True, True, HTTPStatus.NOT_FOUND, False, None),  # no run (but has file store data)
    ],
)
async def test_get_run_artifact_data(
    mocked_pod: MockedPod,
    client: AsyncClient,
    pg_base_config,
    reporting_data_version: int,
    reporting_data_json: str,
    valid_jwt_admin1,
    run_id: int,
    has_finalisation_data: bool,
    has_reporting_data: bool,
    has_existing_report: bool,
    expected_status: HTTPStatus,
    expect_generation: bool,
    expected_headers: tuple[str, str, str, str] | None,
):
    """Does fetching the run artifact data work under common conditions"""

    # Arrange
    expected_user: str | None = None
    expected_test_id: str | None = None
    expected_group_name: str | None = None
    expected_group_id: str | None = None
    if expected_headers is not None:
        expected_user, expected_test_id, expected_group_name, expected_group_id = expected_headers

    # Construct the file store as per test requirements
    original_pdf_data = b"original pdf data"
    finalization_zip_bytes = None
    if has_finalisation_data or has_reporting_data:
        finalization_zip_bytes = create_runner_finalisation_zip(
            has_finalisation_data=has_finalisation_data,
            reporting_data_version_json=(reporting_data_version, reporting_data_json) if has_reporting_data else None,
        )
    load_file_store_for_test(
        run_id,
        finalisation_zip_bytes=finalization_zip_bytes,
        existing_report_bytes=original_pdf_data if has_existing_report else None,
    )
    expect_any_pdf_file = has_reporting_data or expect_generation

    # Act
    res = await client.get(f"admin/run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        zip_data = res.read()

        with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:
            if expect_any_pdf_file:
                pdf_data = archive.read(REPORT_FILE_NAME)
                if expect_generation:
                    assert pdf_data != original_pdf_data
                    assert_pdf_file(pdf_data)
                else:
                    assert pdf_data == original_pdf_data
            else:
                assert REPORT_FILE_NAME not in archive.namelist()

        assert res.headers[HEADER_USER_NAME] == expected_user
        assert res.headers[HEADER_TEST_ID] == expected_test_id
        assert res.headers[HEADER_RUN_ID] == str(run_id)
        assert res.headers[HEADER_GROUP_ID] == expected_group_id
        assert res.headers[HEADER_GROUP_NAME] == expected_group_name


@pytest.mark.parametrize(
    "run_id,has_finalisation_data,has_reporting_data,has_existing_report,expected_status,expect_pdf,expected_headers",
    [
        (1, False, False, False, HTTPStatus.NOT_FOUND, False, (None, None, None, None)),  # no run finalisation data
        (1, True, False, False, HTTPStatus.OK, False, ("user1@cactus.example.com", "ALL-01", "name-1", "1")),
        (1, True, True, False, HTTPStatus.OK, True, ("user1@cactus.example.com", "ALL-01", "name-1", "1")),
        (5, True, True, True, HTTPStatus.OK, True, ("user1@cactus.example.com", "ALL-01", "name-2", "2")),
        (99, True, True, True, HTTPStatus.NOT_FOUND, False, (None, None, None, None)),  # run does not exist
    ],
)
async def test_regenerate_run_report_and_get_artifact_data(
    mocked_pod: MockedPod,
    pg_base_config,
    client: AsyncClient,
    valid_jwt_admin1,
    reporting_data_json: str,
    reporting_data_version: int,
    run_id: int,
    has_finalisation_data: bool,
    has_reporting_data: bool,
    has_existing_report: bool,
    expected_status: HTTPStatus,
    expect_pdf: bool,
    expected_headers: tuple[str, str, str, str] | None,
):
    """Does regenerating and fetching the run artifact data work under common conditions

    expected_headers: expected_user, expected_test_id, expected_group_name, expected_group_id"""

    # Arrange
    expected_user: str | None = None
    expected_test_id: str | None = None
    expected_group_name: str | None = None
    expected_group_id: str | None = None
    if expected_headers is not None:
        expected_user, expected_test_id, expected_group_name, expected_group_id = expected_headers

    # Construct the file store as per test requirements
    original_pdf_data = b"original pdf data"
    finalization_zip_bytes = None
    if has_finalisation_data or has_reporting_data:
        finalization_zip_bytes = create_runner_finalisation_zip(
            has_finalisation_data=has_finalisation_data,
            reporting_data_version_json=(reporting_data_version, reporting_data_json) if has_reporting_data else None,
        )
    load_file_store_for_test(
        run_id,
        finalisation_zip_bytes=finalization_zip_bytes,
        existing_report_bytes=original_pdf_data if has_existing_report else None,
    )

    # The admin needs a registered user record (for audit logging)
    async with generate_async_session(pg_base_config) as session:
        admin = User(subject_id="admin1", issuer_id=os.environ["JWTAUTH_ISSUER"])
        session.add(admin)
        await session.flush()
        admin_user_id = admin.user_id
        await session.commit()

    # Act
    res = await client.get(f"admin/run/{run_id}/regenerate", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        zip_data = res.read()
        with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:
            if expect_pdf:
                pdf_data = archive.read(REPORT_FILE_NAME)
                assert pdf_data != original_pdf_data
                assert_pdf_file(pdf_data)
            else:
                assert REPORT_FILE_NAME not in archive.namelist()

        assert res.headers[HEADER_USER_NAME] == expected_user
        assert res.headers[HEADER_TEST_ID] == expected_test_id
        assert res.headers[HEADER_RUN_ID] == str(run_id)
        assert res.headers[HEADER_GROUP_ID] == expected_group_id
        assert res.headers[HEADER_GROUP_NAME] == expected_group_name

    expected_audit_logs = [(admin_user_id, AuditChangeType.RUN_REPORT_REGENERATED, [run_id])]
    await assert_audit_logs(pg_base_config, expected_audit_logs if expected_status == HTTPStatus.OK else [])


@pytest.mark.asyncio
async def test_regenerate_run_report_unregistered_admin(client, pg_base_config, valid_jwt_admin1):
    """Regenerations need to be attributable to a user - base_config has no record for this admin"""
    res = await client.get("admin/run/1/regenerate", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.FORBIDDEN
    await assert_audit_logs(pg_base_config, [])


@pytest.mark.asyncio
async def test_admin_get_run_power_limit_chart_run_not_found(client, pg_base_config, valid_jwt_admin1):
    res = await client.get("/admin/run/99/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_admin_get_run_power_limit_chart_no_artifact(client, pg_base_config, valid_jwt_admin1):
    """Run 1 exists but has no artifact."""
    res = await client.get("/admin/run/1/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.asyncio
@patch("cactus_orchestrator.api.admin.generate_power_limit_chart", return_value=None)
async def test_admin_get_run_power_limit_chart_insufficient_data(mock_chart, client, pg_base_config, valid_jwt_admin1):
    """Returns 404 when chart generation returns None (no DER data in artifact)."""
    res = await client.get("/admin/run/5/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.asyncio
@patch("cactus_orchestrator.api.admin.generate_power_limit_chart", return_value="<html>chart</html>")
async def test_admin_get_run_power_limit_chart_ok(mock_chart, client, pg_base_config, valid_jwt_admin1):
    """Returns 200 text/html when chart generation succeeds."""
    res = await client.get("/admin/run/5/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.OK
    assert res.headers["content-type"].startswith("text/html")
    assert "<html>chart</html>" in res.text
    assert mock_chart.call_args.kwargs["deploy_release_tag"] is None  # No deploy releases recorded


@pytest.mark.asyncio
async def test_admin_get_compliance_requests_paginated(client, pg_compliance_config, valid_jwt_admin1):

    # Arrange
    expected_compliance_request_ids = [2, 3, 4, 1]  # newest to oldest compliance requests

    # Act
    res = await client.get("/admin/compliance_request", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.OK

    data = res.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert expected_compliance_request_ids == [i["compliance_request_id"] for i in data["items"]]


@pytest.mark.asyncio
async def test_admin_get_compliance_requests_no_requests(client, pg_base_config, valid_jwt_admin1):

    # Arrange
    expected_compliance_request_ids = []  # pg_base_config has no compliance requests

    # Act
    res = await client.get("/admin/compliance_request", headers={"Authorization": f"Bearer {valid_jwt_admin1}"})
    assert res.status_code == HTTPStatus.OK

    data = res.json()
    assert isinstance(data, dict)
    assert "items" in data
    assert expected_compliance_request_ids == [i["compliance_request_id"] for i in data["items"]]


@pytest.mark.parametrize(
    "compliance_request_id, expected_status_code",
    [(1, HTTPStatus.OK), (2, HTTPStatus.OK), (3, HTTPStatus.OK), (99, HTTPStatus.NOT_FOUND)],
)
@pytest.mark.asyncio
async def test_admin_get_compliance_request(
    compliance_request_id: int, expected_status_code: HTTPStatus, client, pg_compliance_config, valid_jwt_admin1
):
    # Act
    res = await client.get(
        f"/admin/compliance_request/{compliance_request_id}", headers={"Authorization": f"Bearer {valid_jwt_admin1}"}
    )
    assert res.status_code == expected_status_code

    if res.status_code == HTTPStatus.OK:
        compliance_request = ComplianceRequestResponse.from_json(res.text)
        assert compliance_request.compliance_request_id == compliance_request_id


@pytest.mark.asyncio
async def test_update_compliance_request(client, pg_compliance_config, valid_jwt_admin1):
    # Arrange
    request_params = generate_class_instance(ComplianceRequestUpdateRequest)
    attrs_to_set_none = ["der_brand", "der_oem", "der_series", "der_white_labelled_models"]
    for attr in attrs_to_set_none:
        setattr(request_params, attr, None)

    assert isinstance(request_params, ComplianceRequestUpdateRequest)
    compliance_request_id = 1

    # Act
    res = await client.put(
        f"/admin/compliance_request/{compliance_request_id}",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
        content=request_params.to_json(),
    )

    # Assert
    assert res.status_code == HTTPStatus.OK

    await assert_audit_logs(pg_compliance_config, [(4, AuditChangeType.COMPLIANCE_REQUEST_UPDATED, [1])])


@pytest.mark.asyncio
async def test_update_compliance_request_rejects_sandbox_runs(client, pg_compliance_config, valid_jwt_admin1):
    """Sandbox runs are ineligible for compliance"""
    async with generate_async_session(pg_compliance_config) as session:
        await session.execute(update(Run).where(Run.run_id == 3).values(is_sandbox=True))
        await session.commit()

    res = await client.put(
        "/admin/compliance_request/2",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
        content=ComplianceRequestUpdateRequest(runs={1, 3}).to_json(),
    )

    assert res.status_code == HTTPStatus.BAD_REQUEST
    await assert_audit_logs(pg_compliance_config, [])


@pytest.mark.parametrize(
    "compliance_request_id, expected_status_code",
    [(99, HTTPStatus.NOT_FOUND), (1, HTTPStatus.BAD_REQUEST), (2, HTTPStatus.OK)],
)
@pytest.mark.asyncio
async def test_delete_compliance_request(
    compliance_request_id: int, expected_status_code: HTTPStatus, client, pg_compliance_config, valid_jwt_admin1
):
    # Act
    res = await client.delete(
        f"/admin/compliance_request/{compliance_request_id}",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
    )

    # Assert
    assert res.status_code == expected_status_code

    expected = [(4, AuditChangeType.COMPLIANCE_REQUEST_DELETED, [compliance_request_id])]
    await assert_audit_logs(pg_compliance_config, expected if expected_status_code == HTTPStatus.OK else [])


@pytest.mark.asyncio
async def test_delete_compliance_request_unregistered_admin(client, pg_base_config, valid_jwt_admin1):
    """Deletes need to be attributable to a user - base_config has no record for this admin"""
    res = await client.delete(
        "/admin/compliance_request/1",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
    )

    assert res.status_code == HTTPStatus.FORBIDDEN


@pytest.mark.asyncio
async def test_finalise_compliance_request_failure(client, pg_compliance_config, valid_jwt_admin1, caplog):
    """Failures should be logged but not audited"""
    with patch(
        "cactus_orchestrator.api.admin.save_compliance_finalisation_report", side_effect=Exception("mock failure")
    ):
        res = await client.post(
            "/admin/compliance_request/1/artifact",
            headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
        )

    assert res.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
    assert "mock failure" in caplog.text
    await assert_audit_logs(pg_compliance_config, [])


@pytest.mark.parametrize(
    "compliance_request_id, stored_finalisation_id, stored_pdf_bytes, expected_status",
    [
        (1, 1, bytes([0, 99, 120, 4]), HTTPStatus.OK),
        (4, 2, bytes([0, 11, 1]), HTTPStatus.OK),
        (1, 1, None, HTTPStatus.NOT_FOUND),  # No PDF data
        (1, 2, b"123", HTTPStatus.NOT_FOUND),  # PDF data under a different finalisation record
        (1, 99, b"123", HTTPStatus.NOT_FOUND),  # PDF data under a different finalisation record
        (99, 1, b"123", HTTPStatus.NOT_FOUND),  # Request ID is wrong
    ],
)
@pytest.mark.asyncio
async def test_fetch_compliance_request_artifact_admin(
    client,
    pg_compliance_config,
    valid_jwt_admin1,
    compliance_request_id: int,
    stored_finalisation_id: int,
    stored_pdf_bytes: bytes | None,
    expected_status: HTTPStatus,
):
    # Arrange
    settings = get_current_settings()
    if stored_pdf_bytes is not None:
        save_compliance_finalisation_report(settings.file_store_path, stored_finalisation_id, stored_pdf_bytes)

    # Act
    res = await client.get(
        f"/admin/compliance_request/{compliance_request_id}/artifact",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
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
async def test_finalise_compliance_request(client, pg_compliance_config, valid_jwt_admin1):
    # Arrange
    compliance_request_id = 1  # it's possible to finalise an already finalised compliance request

    # Act
    res = await client.post(
        f"/admin/compliance_request/{compliance_request_id}/artifact",
        headers={"Authorization": f"Bearer {valid_jwt_admin1}"},
    )

    # Assert
    assert res.status_code == HTTPStatus.OK
    assert isinstance(res.content, bytes)
    assert_pdf_file(res.content)
    assert res.headers["content-type"] == "application/pdf"
    assert res.headers["content-disposition"] and "attachment; filename=" in res.headers["content-disposition"]

    await assert_audit_logs(
        pg_compliance_config, [(4, AuditChangeType.COMPLIANCE_REQUEST_FINALISED, [compliance_request_id])]
    )
