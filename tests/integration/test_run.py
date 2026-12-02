import os
from collections.abc import Generator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from itertools import product
from unittest.mock import AsyncMock, Mock, patch

import pytest
from assertical.asserts.time import assert_nowish
from assertical.asserts.type import assert_list_type
from assertical.fake.generator import generate_class_instance
from assertical.fixtures.postgres import generate_async_session
from cactus_runner.client import RunnerClientError
from cactus_runner.models import CheckResult, ReportingData_v1, RunnerState
from cactus_schema.orchestrator import (
    HEADER_GROUP_ID,
    HEADER_GROUP_NAME,
    HEADER_RUN_ID,
    HEADER_TEST_ID,
    HEADER_USER_NAME,
    InitRunRequest,
    InitRunResponse,
    ProceedResponse,
    RunGroupCertificateAssignRequest,
    RunResponse,
    RunTestProcedureResponse,
    StartRunResponse,
    UpdatePlaylistRequest,
    UpdatePlaylistResponse,
)
from cactus_schema.runner import (
    InitResponseBody,
    ManualAction,
    ManualActionLog,
    RequestData,
    RequestList,
    RunnerStatus,
    RunRequest,
    TestDefinition,
    WarningEntry,
)
from cactus_test_definitions.client import TestProcedureId
from httpx import AsyncClient
from sqlalchemy import func, select, update

from cactus_orchestrator.api.run import finalise_run, get_run_warnings, is_all_criteria_met
from cactus_orchestrator.filestore import (
    ERROR_FILE_NAME,
    REPORT_FILE_NAME,
    fetch_run_zip,
    run_report_exists,
    run_zip_exists,
)
from cactus_orchestrator.model import (
    SANDBOX_TEST_PROCEDURE_ID,
    AuditChangeType,
    Certificate,
    DeployRelease,
    Run,
    RunGroup,
    RunStatus,
    User,
)
from cactus_orchestrator.pod.models import generate_dynamic_uri_external_host, generate_static_uri_external_host
from cactus_orchestrator.settings import get_current_settings
from tests.utils.audit import assert_audit_logs
from tests.utils.certificate import assign_test_certificate
from tests.utils.filestore import load_file_store_for_test
from tests.utils.pdf import assert_pdf_file
from tests.utils.runner import TEST_FINALISATION_DATA, create_runner_finalisation_zip
from tests.utils.zip import assert_zips_equal, get_zip_arcfile_contents


@dataclass
class MockedPod:
    # Podman lifecycle
    create_pod_run: AsyncMock
    destroy_pod_resources: AsyncMock
    ensure_images: AsyncMock

    # Runner client
    init: Mock
    next_test: Mock
    start: Mock
    finalize: Mock
    status: Mock
    health: Mock
    last_interaction: Mock
    list_requests: Mock
    get_request: Mock
    proceed: Mock
    test_definition: Mock


@pytest.fixture
def mocked_pod() -> Generator[MockedPod, None, None]:
    with (
        patch("cactus_orchestrator.api.run.create_pod_run", new_callable=AsyncMock) as mock_create_pod_run,
        patch(
            "cactus_orchestrator.api.run.destroy_pod_resources", new_callable=AsyncMock
        ) as mock_destroy_pod_resources,
        patch("cactus_orchestrator.api.run.ensure_images", new_callable=AsyncMock) as mock_ensure_images,
        patch("cactus_orchestrator.api.run.RunnerClient.initialise") as init,
        patch("cactus_orchestrator.api.run.RunnerClient.next_test") as next_test,
        patch("cactus_orchestrator.api.run.RunnerClient.start") as start,
        patch("cactus_orchestrator.api.run.RunnerClient.finalize") as finalize,
        patch("cactus_orchestrator.api.run.RunnerClient.status") as status,
        patch("cactus_orchestrator.api.run.RunnerClient.last_interaction") as last_interaction,
        patch("cactus_orchestrator.api.run.RunnerClient.health") as health,
        patch("cactus_orchestrator.api.run.RunnerClient.list_requests") as list_requests,
        patch("cactus_orchestrator.api.run.RunnerClient.get_request") as get_request,
        patch("cactus_orchestrator.api.run.RunnerClient.proceed") as proceed,
        patch("cactus_orchestrator.api.run.RunnerClient.test_definition") as test_definition,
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
            next_test=next_test,
            start=start,
            finalize=finalize,
            status=status,
            last_interaction=last_interaction,
            health=health,
            list_requests=list_requests,
            get_request=get_request,
            proceed=proceed,
            test_definition=test_definition,
        )


@pytest.fixture
def finalisation_zip_bytes(reporting_data_json, reporting_data_version) -> bytes:
    return create_runner_finalisation_zip(reporting_data_version_json=(reporting_data_version, reporting_data_json))


@pytest.mark.parametrize(
    "is_device_cert, run_group_id, expected_version",
    [
        (True, 1, "v1.2"),
        (False, 1, "v1.2"),
        (True, 2, "v1.3-beta/storage"),
        (False, 2, "v1.3-beta/storage"),
    ],
)
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_run_dynamic_uris(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
    is_device_cert: bool,
    run_group_id: int,
    expected_version: str,
):
    """Just a simple test of starting a run with all k8s functions stubbed under various circumstances"""

    subscription_domain = "abc.def"

    mocked_pod.health.return_value = True

    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, is_device_cert)
        run_group.is_static_uri = False

        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CREATED
    response_model: InitRunResponse = InitRunResponse.from_json(res.text)
    assert os.environ["CACTUS_FQDN"] in response_model.test_url, "The returned URI should be public facing"
    assert res.headers["Location"] == f"/run/{response_model.run_id}"

    expected_static_uri_host = generate_static_uri_external_host(os.environ["CACTUS_FQDN"], run_group_id)
    expected_dynamic_uri_host = generate_dynamic_uri_external_host(
        os.environ["CACTUS_FQDN"], run_group_id, response_model.run_id
    )
    assert expected_dynamic_uri_host in response_model.test_url
    assert expected_static_uri_host not in response_model.test_url
    assert response_model.test_url.endswith("/dcap")

    # Check the teststack was spawned
    mocked_pod.create_pod_run.assert_awaited_once()

    # Check init was called with a single RunRequest (not a list) for backwards compatibility
    mocked_pod.init.assert_awaited_once()
    run_request = mocked_pod.init.call_args_list[0].kwargs["run_request"]
    assert isinstance(run_request, RunRequest)
    assert not isinstance(run_request, list)
    assert run_request.test_definition.test_procedure_id == TestProcedureId.ALL_01
    if is_device_cert:
        assert run_request.run_group.test_certificates.aggregator is None
        assert run_request.run_group.test_certificates.device == client_cert_pem_bytes.decode()
    else:
        assert run_request.run_group.test_certificates.device is None
        assert run_request.run_group.test_certificates.aggregator == client_cert_pem_bytes.decode()
    assert run_request.test_config.subscription_domain == subscription_domain
    assert run_request.run_id == str(response_model.run_id)
    assert run_request.run_group.csip_aus_version == expected_version

    # Check the DB
    async with generate_async_session(pg_base_config) as session:
        new_run = (await session.execute(select(Run).where(Run.run_id == response_model.run_id))).scalar_one()
        assert new_run.run_group_id == run_group_id
        assert new_run.run_status == RunStatus.initialised
        assert new_run.finalised_at is None
        assert new_run.pod_name is not None and str(response_model.run_id) in new_run.pod_name
        assert_nowish(new_run.created_at)

    async with generate_async_session(pg_base_config) as session:
        new_run = (await session.execute(select(Run).where(Run.run_id == response_model.run_id))).scalar_one()
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        assert run_group.certificate_id is not None
        assert new_run.certificate_id == run_group.certificate_id
        assert new_run.is_device_cert is is_device_cert

    run_response = await _get_playlist_run_response(client, valid_jwt_user1, response_model.run_id)
    assert run_response.certificate_id == new_run.certificate_id

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_CREATED, [response_model.run_id])])


@pytest.mark.parametrize("is_started_response", [True, False])
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_sandbox_run(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
    is_started_response: bool,
):
    """Sandbox runs are created from the supplied sandbox_yaml which is forwarded to the runner"""
    run_group_id = 1
    sandbox_yaml = "Description: My sandbox test\nCategory: Sandbox\n"

    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=is_started_response)
    async with generate_async_session(pg_base_config) as session:
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        run_group.is_static_uri = False
        await session.commit()

    # Act
    req = InitRunRequest(sandbox_yaml=sandbox_yaml)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CREATED
    response_model: InitRunResponse = InitRunResponse.from_json(res.text)
    assert response_model.playlist_execution_id is None
    assert response_model.playlist_runs is None

    mocked_pod.create_pod_run.assert_awaited_once()
    mocked_pod.init.assert_awaited_once()
    run_request = mocked_pod.init.call_args_list[0].kwargs["run_request"]
    assert isinstance(run_request, RunRequest)
    assert run_request.test_definition.test_procedure_id == SANDBOX_TEST_PROCEDURE_ID
    assert run_request.test_definition.yaml_definition == sandbox_yaml
    assert run_request.run_id == str(response_model.run_id)

    async with generate_async_session(pg_base_config) as session:
        new_run = (await session.execute(select(Run).where(Run.run_id == response_model.run_id))).scalar_one()
        assert new_run.is_sandbox is True
        assert new_run.testprocedure_id == SANDBOX_TEST_PROCEDURE_ID
        assert new_run.playlist_execution_id is None
        assert new_run.run_status == (RunStatus.started if is_started_response else RunStatus.initialised)

    run_response = await _get_playlist_run_response(client, valid_jwt_user1, response_model.run_id)
    assert run_response.is_sandbox is True
    assert run_response.test_procedure_id == SANDBOX_TEST_PROCEDURE_ID
    assert run_response.classes is None

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_CREATED, [response_model.run_id])])


@pytest.mark.parametrize(
    "req",
    [
        InitRunRequest(sandbox_yaml="abc: 123", test_procedure_id=TestProcedureId.ALL_01),
        InitRunRequest(sandbox_yaml="abc: 123", test_procedure_ids=[TestProcedureId.ALL_01]),
        InitRunRequest(sandbox_yaml="abc: 123", start_index=0),
        InitRunRequest(sandbox_yaml=""),
        InitRunRequest(sandbox_yaml="  \n "),
    ],
)
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_sandbox_run_bad_request(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1, req: InitRunRequest
):
    async with generate_async_session(pg_base_config) as session:
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == 1))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        await session.commit()

    res = await client.post(
        "/run_group/1/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    assert res.status_code == HTTPStatus.BAD_REQUEST
    mocked_pod.create_pod_run.assert_not_awaited()
    mocked_pod.init.assert_not_called()
    async with generate_async_session(pg_base_config) as session:
        assert (await session.execute(select(func.count()).select_from(Run).where(Run.is_sandbox))).scalar_one() == 0


@pytest.mark.parametrize("is_device_cert, is_started_response", list(product([True, False], [True, False])))
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_run_static_uri(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
    is_device_cert: bool,
    is_started_response: bool,
):
    """Just a simple test of starting a run with all k8s functions stubbed when URIs are requested to be static"""

    # The cert we WONT be using will be expired to ensure it doesn't block us

    subscription_domain = "abc.def"
    run_group_id = 1
    expected_version = "v1.2"

    mocked_pod.health.return_value = True

    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=is_started_response)

    async with generate_async_session(pg_base_config) as session:
        # Firstly ensure all user runs are expired before we start
        await session.execute(update(Run).values(run_status=RunStatus.terminated).where(Run.run_group_id.in_([1, 2])))

        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        run_group.is_static_uri = True
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, is_device_cert)

        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CREATED
    response_model: InitRunResponse = InitRunResponse.from_json(res.text)
    assert os.environ["CACTUS_FQDN"] in response_model.test_url, "The returned URI should be public facing"
    assert res.headers["Location"] == f"/run/{response_model.run_id}"

    expected_static_uri_host = generate_static_uri_external_host(os.environ["CACTUS_FQDN"], run_group_id)
    expected_dynamic_uri_host = generate_dynamic_uri_external_host(
        os.environ["CACTUS_FQDN"], run_group_id, response_model.run_id
    )
    assert expected_dynamic_uri_host not in response_model.test_url
    assert expected_static_uri_host in response_model.test_url
    assert response_model.test_url.endswith("/dcap")

    # Check the teststack was spawned
    mocked_pod.create_pod_run.assert_awaited_once()

    # Check init was called with a single RunRequest (not a list) for backwards compatibility
    mocked_pod.init.assert_awaited_once()
    run_request = mocked_pod.init.call_args_list[0].kwargs["run_request"]
    assert isinstance(run_request, RunRequest)
    assert not isinstance(run_request, list)
    assert run_request.test_definition.test_procedure_id == TestProcedureId.ALL_01
    if is_device_cert:
        assert run_request.run_group.test_certificates.aggregator is None
        assert run_request.run_group.test_certificates.device == client_cert_pem_bytes.decode()
    else:
        assert run_request.run_group.test_certificates.device is None
        assert run_request.run_group.test_certificates.aggregator == client_cert_pem_bytes.decode()
    assert run_request.test_config.subscription_domain == subscription_domain
    assert run_request.run_id == str(response_model.run_id)
    assert run_request.run_group.csip_aus_version == expected_version

    # Check the DB
    async with generate_async_session(pg_base_config) as session:
        new_run = (await session.execute(select(Run).where(Run.run_id == response_model.run_id))).scalar_one()
        assert new_run.run_group_id == run_group_id

        if is_started_response:
            assert new_run.run_status == RunStatus.started
        else:
            assert new_run.run_status == RunStatus.initialised
        assert new_run.finalised_at is None
        assert new_run.pod_name is not None and str(response_model.run_id) in new_run.pod_name
        assert_nowish(new_run.created_at)


@pytest.mark.asyncio
async def test_spawn_teststack_and_init_failure_from_create(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
):
    """If the pod creation fails - ensure that the everything is destroyed"""

    # Arrange
    subscription_domain = "abc.def"
    run_group_id = 1

    # Ensure the init call fails
    mocked_pod.create_pod_run.side_effect = Exception("mock error")

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes)
        run_group.is_static_uri = False

        initial_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()

        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        timeout=timedelta(seconds=30),
    )

    # Assert
    assert res.status_code == HTTPStatus.INTERNAL_SERVER_ERROR

    # Check the teststack was spawned
    mocked_pod.create_pod_run.assert_awaited_once()
    mocked_pod.init.assert_not_called()

    async with generate_async_session(pg_base_config) as session:
        after_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()
        assert initial_run_count == after_run_count

    await assert_audit_logs(pg_base_config, [])


@pytest.mark.asyncio
async def test_spawn_teststack_and_init_failure_from_init(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
):
    """If the call to init runner is failing - ensure that the init is aborted and the test stack is torn down"""

    # Arrange
    subscription_domain = "abc.def"
    run_group_id = 1

    # Ensure the init call fails
    mocked_pod.init.side_effect = RunnerClientError("Fake error")

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes)
        run_group.is_static_uri = False

        initial_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()

        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
        timeout=timedelta(seconds=30),
    )

    # Assert
    assert res.status_code == HTTPStatus.INTERNAL_SERVER_ERROR

    # Check the teststack was spawned then torn down when the runner client init called failed
    mocked_pod.create_pod_run.assert_awaited_once()
    mocked_pod.init.assert_awaited_once()
    mocked_pod.destroy_pod_resources.assert_awaited_once()

    async with generate_async_session(pg_base_config) as session:
        after_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()
        assert initial_run_count == after_run_count

    await assert_audit_logs(pg_base_config, [])


@pytest.mark.parametrize(
    "is_device_cert",
    [True, False],
)
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_run_static_uri_collision(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
    is_device_cert: bool,
):
    """Starting a static URI run should fail if there is an existing run for the run group"""

    subscription_domain = "abc.def"
    run_group_id = 1  # There are already running runs (in the db) under this run_group

    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, is_device_cert)
        run_group.is_static_uri = True

        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CONFLICT

    # Check the teststack was NOT spawned
    mocked_pod.create_pod_run.assert_not_awaited()


@pytest.mark.parametrize("run_group_id", [3, 99])
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_run_bad_run_group_id(
    client,
    mocked_pod: MockedPod,
    valid_jwt_user1,
    run_group_id: int,
):
    """Can't start a run for a run group outside user's scope"""

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.FORBIDDEN

    # Check the teststack was NOT spawned
    mocked_pod.create_pod_run.assert_not_awaited()


@pytest.mark.parametrize(
    "is_device_cert",
    [True, False],
)
@pytest.mark.asyncio
async def test_spawn_teststack_and_init_run_expired_certs(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_expired_pem_bytes,
    valid_jwt_user1,
    is_device_cert: bool,
):
    """Can't start a run for a run group outside user's scope"""

    run_group_id = 1

    # Arrange
    async with generate_async_session(pg_base_config) as session:
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_expired_pem_bytes, is_device_cert)
        await session.commit()

    # Act
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.EXPECTATION_FAILED

    # Check the teststack was NOT spawned
    mocked_pod.create_pod_run.assert_not_awaited()


@pytest.mark.parametrize("run_id, expected_success", [(6, True), (1, False), (99, False)])
@pytest.mark.asyncio
async def test_start_run(
    client, mocked_pod: MockedPod, pg_base_config, valid_jwt_user2, run_id: int, expected_success: bool
):
    """Can a user start runs that are visible to them?"""

    # Act
    res = await client.post(f"/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt_user2}"})

    # Assert
    if expected_success:
        assert res.status_code == HTTPStatus.OK
        response_model: StartRunResponse = StartRunResponse.from_json(res.text)
        assert os.environ["CACTUS_FQDN"] in response_model.test_url, "The returned URI should be public facing"

        mocked_pod.start.assert_called_once()

        async with generate_async_session(pg_base_config) as session:
            new_run = (await session.execute(select(Run).where(Run.run_id == run_id))).scalar_one()
            assert new_run.run_status == RunStatus.started
    else:
        assert res.status_code == HTTPStatus.NOT_FOUND

        mocked_pod.start.assert_not_called()

        async with generate_async_session(pg_base_config) as session:
            new_run = (await session.execute(select(Run).where(Run.run_id == run_id))).scalar_one_or_none()
            if new_run is not None:
                assert new_run.run_status == RunStatus.initialised

    expected = [(2, AuditChangeType.RUN_STARTED, [run_id])]
    await assert_audit_logs(pg_base_config, expected if expected_success else [])


@pytest.mark.asyncio
async def test_start_run_precondition_failed(client, mocked_pod: MockedPod, pg_base_config, valid_jwt_user1):
    """Will a precondition failed error from the runner proxy the right info to the client"""

    # Arrange
    error_message = "my mock error message"
    mocked_pod.start.side_effect = RunnerClientError(
        "Some sort of error", http_status_code=HTTPStatus.PRECONDITION_FAILED, error_message=error_message
    )
    run_id = 1

    # Act
    response = await client.post(f"/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert response.status_code == HTTPStatus.PRECONDITION_FAILED
    data = response.json()
    assert data["detail"] == error_message, "The error message we want to communicate is sent via the detail prop"

    await assert_audit_logs(pg_base_config, [])


@pytest.mark.parametrize(
    "run_group_id, finalised, expected_run_ids",
    [(1, None, [8, 7, 4, 3, 2, 1]), (1, True, [7, 4, 3, 2]), (1, False, [8, 1]), (2, None, [5]), (3, None, None)],
)
@pytest.mark.asyncio
async def test_get_group_runs_paginated(
    client,
    pg_base_config,
    valid_jwt_user1,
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
        f"/run_group/{run_group_id}/run", params=params, headers={"Authorization": f"Bearer {valid_jwt_user1}"}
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
    "params, expected_run_ids, expected_pagination",
    [
        # run group 1 has runs [8, 7, 4, 3, 2, 1]
        ({}, [8, 7, 4, 3, 2, 1], (1, 6, 50, 1, None, None)),
        ({"size": 4}, [8, 7, 4, 3], (1, 6, 4, 2, None, 2)),
        ({"size": 4, "page": 2}, [2, 1], (2, 6, 4, 2, 1, None)),
        ({"size": 2, "page": 2}, [4, 3], (2, 6, 2, 3, 1, 3)),
        ({"size": 2, "page": 9}, [], (9, 6, 2, 3, 8, None)),
        ({"size": 1, "page": 1, "finalised": True}, [7], (1, 4, 1, 4, None, 2)),
    ],
)
@pytest.mark.asyncio
async def test_get_group_runs_pagination_params(
    client,
    pg_base_config,
    valid_jwt_user1,
    params: dict,
    expected_run_ids: list[int],
    expected_pagination: tuple[int, int, int, int, int | None, int | None],
):
    """Checks page/size query params are honoured and the Pagination metadata is correct"""
    res = await client.get("/run_group/1/run", params=params, headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK
    data = res.json()
    assert expected_run_ids == [i["run_id"] for i in data["items"]]
    current_page, total_items, page_size, total_pages, prev_page, next_page = expected_pagination
    assert data["current_page"] == current_page
    assert data["total_items"] == total_items
    assert data["page_size"] == page_size
    assert data["total_pages"] == total_pages
    assert data["prev_page"] == prev_page
    assert data["next_page"] == next_page


@pytest.mark.parametrize("params", [{"page": 0}, {"page": -1}, {"size": 0}, {"size": 101}, {"page": "abc"}])
@pytest.mark.asyncio
async def test_get_group_runs_invalid_pagination_params(client, pg_base_config, valid_jwt_user1, params: dict):
    res = await client.get("/run_group/1/run", params=params, headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


@pytest.mark.parametrize(
    "run_id, expected_status",
    [(1, HTTPStatus.OK), (7, HTTPStatus.OK), (5, HTTPStatus.OK), (6, HTTPStatus.NOT_FOUND), (99, HTTPStatus.NOT_FOUND)],
)
@pytest.mark.asyncio
async def test_get_individual_run(client, pg_base_config, valid_jwt_user1, run_id, expected_status):
    """Test fetching a single run by ID"""

    # Act
    res = await client.get(f"/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        run_response = RunResponse.from_json(res.text)
        assert run_response.run_id == run_id
        assert run_response.test_url


@pytest.mark.parametrize(
    "run_id, expected_status, expected_pod_teardown, expected_delete",
    [
        (1, HTTPStatus.NO_CONTENT, True, True),
        (2, HTTPStatus.NO_CONTENT, False, True),
        (4, HTTPStatus.NO_CONTENT, False, True),
        (6, HTTPStatus.NOT_FOUND, False, False),  # Another user owns this run
        (99, HTTPStatus.NOT_FOUND, False, False),  # run DNE
    ],
)
@pytest.mark.asyncio
async def test_delete_individual_run(
    client,
    pg_base_config,
    valid_jwt_user1,
    mocked_pod: MockedPod,
    run_id: int,
    expected_status: HTTPStatus,
    expected_pod_teardown: bool,
    expected_delete: bool,
):
    """Can individual runs be deleted for a specific user"""

    # Act
    async with generate_async_session(pg_base_config) as session:
        before_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()

    response = await client.delete(f"/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert response.status_code == expected_status
    async with generate_async_session(pg_base_config) as session:
        after_run_count = (await session.execute(select(func.count()).select_from(Run))).scalar_one()
        db_run = (await session.execute(select(Run).where(Run.run_id == run_id))).scalar_one_or_none()

        if expected_delete:
            assert after_run_count == before_run_count - 1
            assert db_run is None
        else:
            assert after_run_count == before_run_count

    if expected_pod_teardown:
        mocked_pod.destroy_pod_resources.assert_awaited_once()
    else:
        mocked_pod.destroy_pod_resources.assert_not_awaited()

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_DELETED, [run_id])] if expected_delete else [])


@pytest.mark.parametrize(
    "reporting_data, expected",
    [
        (None, None),
        (
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, ""), "bar": CheckResult(True, "")},
                warnings=[],
            ),
            True,
        ),
        (
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, ""), "bar": CheckResult(True, "")},
                warnings=[generate_class_instance(WarningEntry)],
            ),
            True,
        ),
        (
            generate_class_instance(
                ReportingData_v1,
                check_results={},
                warnings=[],
            ),
            True,
        ),
        (
            generate_class_instance(
                ReportingData_v1,
                check_results=None,
                warnings=[],
            ),
            True,
        ),
        (
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, ""), "bar": CheckResult(False, "")},
                warnings=[],
            ),
            False,
        ),  # criteria error
        (
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, ""), "bar": CheckResult(False, "")},
                warnings=[generate_class_instance(WarningEntry)],
            ),
            False,
        ),  # criteria error
    ],
)
def test_is_all_criteria_met(reporting_data: RunnerStatus | None, expected: bool | None):
    actual = is_all_criteria_met(reporting_data)
    assert actual is expected


@pytest.mark.parametrize(
    "reporting_data",
    [
        None,
        generate_class_instance(ReportingData_v1, warnings=[]),
        generate_class_instance(
            ReportingData_v1,
            warnings=[WarningEntry("der-settings.set-max-w-varied", "desc", "msg", datetime(2025, 1, 1, tzinfo=UTC))],
        ),
    ],
)
def test_get_run_warnings(reporting_data: ReportingData_v1 | None):
    actual = get_run_warnings(reporting_data)
    if reporting_data is None:
        assert actual is None
    else:
        assert_list_type(dict, actual, count=len(reporting_data.warnings or []))
        assert actual == [w.to_dict() for w in reporting_data.warnings]


@pytest.mark.parametrize(
    "finalize_success, reporting_version, reporting_data, expect_finalize_data, expect_pass, expect_n_warnings",
    [
        (
            True,
            1,
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, "")},
                warnings=[],
                runner_state=generate_class_instance(RunnerState, optional_is_none=True),
            ),
            True,
            True,
            0,
        ),
        (
            True,
            1,
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, "")},
                warnings=[generate_class_instance(WarningEntry), generate_class_instance(WarningEntry, seed=101)],
                runner_state=generate_class_instance(RunnerState, optional_is_none=True),
            ),
            True,
            True,
            2,
        ),
        (True, None, None, True, False, None),  # Got ZIP data but no reporting data in that ZIP
        (
            True,
            99,
            generate_class_instance(
                ReportingData_v1,
                check_results={"foo": CheckResult(True, "")},
                warnings=[generate_class_instance(WarningEntry), generate_class_instance(WarningEntry, seed=101)],
                runner_state=generate_class_instance(RunnerState, optional_is_none=True),
            ),
            True,
            False,
            None,
        ),  # Got an unexpected version of ReportingData
        (False, None, None, False, False, None),  # Simulate an error in the finalize request
    ],
)
@pytest.mark.asyncio
async def test_finalise_run_creates_run_artifact_and_updates_run(
    pg_base_config,
    mocked_pod: MockedPod,
    finalize_success: bool,
    reporting_version: int | None,
    reporting_data: str | ReportingData_v1 | None,
    expect_finalize_data: bool,
    expect_pass: bool,
    expect_n_warnings: int | None,
):
    """Finalize correctly updates the file store with data requested from the runner (under various conditions)"""
    # Arrange

    # finalize will either return some bytes OR raise an error
    if finalize_success:
        reporting_data_version: tuple[int, str] | None = None
        if reporting_data is not None:
            version = reporting_version if reporting_version is not None else 1
            if isinstance(reporting_data, ReportingData_v1):
                reporting_data_version = (version, reporting_data.to_json())
            else:
                reporting_data_version = (version, reporting_data)

        mocked_pod.finalize.return_value = create_runner_finalisation_zip(
            has_finalisation_data=True, reporting_data_version_json=reporting_data_version
        )
    else:
        mocked_pod.finalize.side_effect = Exception("Mock error for finalize")

    finalise_time = datetime(2023, 4, 5, tzinfo=UTC)
    timeout_seconds = 10
    settings = get_current_settings()
    assert not run_zip_exists(settings.file_store_path, 1), "No data should exist initially"

    # Act
    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == 1))).scalar_one()
        await finalise_run(
            settings, run, "http://mockurl", session, RunStatus.finalised_by_client, finalise_time, timeout_seconds
        )
        await session.commit()

    # Assert
    mocked_pod.finalize.assert_called_once()
    mocked_pod.status.assert_not_called()  # This was a legacy concern - should all be done via finalize now

    assert run_zip_exists(settings.file_store_path, 1) is expect_finalize_data
    assert not run_report_exists(settings.file_store_path, 1), "The report should be generated elsewhere"

    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == 1))).scalar_one()

        assert run.finalised_at == finalise_time
        assert run.run_status == RunStatus.finalised_by_client
        assert run.all_criteria_met is expect_pass

        if expect_n_warnings is None:
            assert run.warnings is None
        else:
            assert run.warnings is not None
            assert_list_type(dict, run.warnings, count=expect_n_warnings)
            assert all([w for w in run.warnings]), "There should be data in the warnings"


@pytest.mark.asyncio
async def test_finalise_run_and_teardown_teststack_success(
    client: AsyncClient, pg_base_config, mocked_pod: MockedPod, finalisation_zip_bytes, valid_jwt_user1
):
    # Arrange
    mocked_pod.finalize.return_value = finalisation_zip_bytes
    settings = get_current_settings()

    # Act
    response = await client.post("/run/1/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert response.status_code == 200
    assert_zips_equal(finalisation_zip_bytes, response.content, ignore_arcnames={REPORT_FILE_NAME})
    assert_pdf_file(get_zip_arcfile_contents(response.content, REPORT_FILE_NAME))

    mocked_pod.finalize.assert_called_once()
    mocked_pod.status.assert_not_called()

    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == 1))).scalar_one()

        assert run.finalised_at is not None
        assert_nowish(run.finalised_at)
        assert run.run_status == RunStatus.finalised_by_client
        assert run.all_criteria_met is True

    assert run_zip_exists(settings.file_store_path, 1), "Finalize data should be persisted"
    assert run_report_exists(settings.file_store_path, 1), "Finalize data should be persisted"
    assert_zips_equal(fetch_run_zip(settings.file_store_path, 1), response.content)

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_FINALISED, [1])])


@pytest.mark.asyncio
async def test_finalise_run_and_teardown_teststack_idempotent(
    client: AsyncClient, pg_base_config, mocked_pod: MockedPod, finalisation_zip_bytes, valid_jwt_user1
):
    """Tests that finalising the same run multiple times will not cause any weird side effects"""

    # Arrange
    mocked_pod.finalize.side_effect = [finalisation_zip_bytes, Exception("Mock exception - shouldn't be raised")]
    mocked_pod.status.side_effect = [
        generate_class_instance(RunnerStatus, step_status={}),
        Exception("Mock exception - shouldn't be raised"),
    ]

    # First request should perform normally and update the DB
    response1 = await client.post("/run/1/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert response1.status_code == 200
    assert_zips_equal(finalisation_zip_bytes, response1.content, ignore_arcnames={REPORT_FILE_NAME})

    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == 1))).scalar_one()

        original_finalised_at = run.finalised_at

        assert run.finalised_at is not None
        assert_nowish(run.finalised_at)
        assert run.run_status == RunStatus.finalised_by_client
        assert run.all_criteria_met is True

    # We should've only cleaned up and finalised once (for the first request)
    mocked_pod.destroy_pod_resources.assert_awaited_once()
    mocked_pod.finalize.assert_called_once()
    mocked_pod.status.assert_not_called()  # This is a legacy concern - we get everything from finalize now

    # Fire off the same request again - it should return the exact same data and the DB should still be OK
    response2 = await client.post("/run/1/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert response2.status_code == 200
    assert response2.content == response1.content
    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == 1))).scalar_one()

        assert run.finalised_at == original_finalised_at, "This shouldn't have changed"
        assert run.run_status == RunStatus.finalised_by_client
        assert run.all_criteria_met is True

    # We should've only cleaned up and finalised once (for the first request)
    mocked_pod.destroy_pod_resources.assert_awaited_once()
    mocked_pod.finalize.assert_called_once()
    mocked_pod.status.assert_not_called()  # This is a legacy concern - we get everything from finalize now

    settings = get_current_settings()
    assert run_zip_exists(settings.file_store_path, 1), "Finalize data should be persisted"
    assert run_report_exists(settings.file_store_path, 1), "Finalize data should be persisted"

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_FINALISED, [1])])  # Only the first request


@pytest.mark.parametrize(
    "run_id, expected_status",
    [
        (1, HTTPStatus.OK),
        (5, HTTPStatus.OK),
        (8, HTTPStatus.OK),
        (2, HTTPStatus.GONE),
        (6, HTTPStatus.NOT_FOUND),
        (99, HTTPStatus.NOT_FOUND),
    ],
)
async def test_get_run_status(mocked_pod, client, pg_base_config, valid_jwt_user1, run_id, expected_status):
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

    res = await client.get(f"run/{run_id}/status", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_status = RunnerStatus.from_dict(res.json())
        assert actual_status == status_response_data
        mocked_pod.status.assert_called_once()
    else:
        mocked_pod.status.assert_not_called()


@pytest.mark.parametrize(
    "run_id, runner_test_procedure_id, expected_status",
    [
        (1, "ALL-01", HTTPStatus.OK),
        (8, "ALL-05", HTTPStatus.OK),
        (8, "ALL-01", HTTPStatus.CONFLICT),  # eg - upcoming playlist run - runner is executing a different test
        (2, "ALL-01", HTTPStatus.GONE),
        (6, "GEN-02", HTTPStatus.NOT_FOUND),  # Belongs to another user
        (99, "ALL-01", HTTPStatus.NOT_FOUND),
    ],
)
@pytest.mark.asyncio
async def test_get_run_test_procedure(
    mocked_pod, client, pg_base_config, valid_jwt_user1, run_id, runner_test_procedure_id, expected_status
):
    mocked_pod.test_definition.return_value = TestDefinition(
        test_procedure_id=runner_test_procedure_id, yaml_definition="Description: abc\n"
    )

    res = await client.get(f"run/{run_id}/test_procedure", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        assert RunTestProcedureResponse.from_json(res.text) == RunTestProcedureResponse(
            test_procedure_id=runner_test_procedure_id, yaml_definition="Description: abc\n"
        )
    if expected_status in (HTTPStatus.OK, HTTPStatus.CONFLICT):
        mocked_pod.test_definition.assert_awaited_once()
    else:
        mocked_pod.test_definition.assert_not_called()


@pytest.mark.asyncio
async def test_get_run_test_procedure_sandbox(mocked_pod, client, pg_base_config, valid_jwt_user1):
    """Sandbox runs report the user supplied YAML (as held by the runner)"""
    async with generate_async_session(pg_base_config) as session:
        await session.execute(
            update(Run).where(Run.run_id == 1).values(is_sandbox=True, testprocedure_id=SANDBOX_TEST_PROCEDURE_ID)
        )
        await session.commit()
    mocked_pod.test_definition.return_value = TestDefinition(
        test_procedure_id=SANDBOX_TEST_PROCEDURE_ID, yaml_definition="my: sandbox"
    )

    res = await client.get("run/1/test_procedure", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK
    assert RunTestProcedureResponse.from_json(res.text) == RunTestProcedureResponse(
        test_procedure_id=SANDBOX_TEST_PROCEDURE_ID, yaml_definition="my: sandbox"
    )


@pytest.mark.asyncio
async def test_get_run_test_procedure_runner_error(mocked_pod, client, pg_base_config, valid_jwt_user1):
    mocked_pod.test_definition.side_effect = RunnerClientError("boom")

    res = await client.get("run/1/test_procedure", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.INTERNAL_SERVER_ERROR


@pytest.mark.parametrize(
    "run_id, expected_status",
    [
        (1, HTTPStatus.OK),
        (5, HTTPStatus.OK),
        (8, HTTPStatus.OK),
        (2, HTTPStatus.GONE),
        (6, HTTPStatus.NOT_FOUND),
        (99, HTTPStatus.NOT_FOUND),
    ],
)
async def test_get_run_request_list(mocked_pod, client, pg_base_config, valid_jwt_user1, run_id, expected_status):
    """Does fetching the run request list work under common conditions"""

    # Act
    expected_request_list = generate_class_instance(RequestList)
    mocked_pod.list_requests.return_value = expected_request_list

    res = await client.get(f"run/{run_id}/requests", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_list = RequestList.from_dict(res.json())
        assert actual_list == expected_request_list
        mocked_pod.list_requests.assert_called_once()
    else:
        mocked_pod.list_requests.assert_not_called()


@pytest.mark.parametrize(
    "run_id, expected_status",
    [
        (1, HTTPStatus.OK),
        (5, HTTPStatus.OK),
        (8, HTTPStatus.OK),
        (2, HTTPStatus.GONE),
        (6, HTTPStatus.NOT_FOUND),
        (99, HTTPStatus.NOT_FOUND),
    ],
)
async def test_get_run_request_data(
    mocked_pod: MockedPod, client, pg_base_config, valid_jwt_user1, run_id, expected_status
):
    """Does fetching the run request list work under common conditions"""

    # Act
    request_id = 315163161
    expected_request_data = generate_class_instance(RequestData)
    mocked_pod.get_request.return_value = expected_request_data

    res = await client.get(
        f"run/{run_id}/requests/{request_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_request = RequestData.from_dict(res.json())
        assert actual_request == expected_request_data
        mocked_pod.get_request.assert_called_once()
        assert (
            mocked_pod.get_request.call_args_list[0].args[1] == request_id
        )  # Ensuring request_id is passed to runner client
    else:
        mocked_pod.get_request.assert_not_called()


@pytest.mark.parametrize(
    "run_id,has_finalisation_data,pdf_data,expected_status,expected_user,expected_test_id,expected_group_name,expected_group_id",
    [
        (1, False, None, HTTPStatus.NOT_FOUND, None, None, None, None),  # no file store data
        (2, True, None, HTTPStatus.OK, "user1@cactus.example.com", "ALL-01", "name-1", "1"),
        (2, True, bytes([1, 1, 1]), HTTPStatus.OK, "user1@cactus.example.com", "ALL-01", "name-1", "1"),
        (2, False, bytes([1, 1, 1]), HTTPStatus.OK, "user1@cactus.example.com", "ALL-01", "name-1", "1"),
        (4, True, bytes([2, 2, 2]), HTTPStatus.OK, "user1@cactus.example.com", "ALL-03", "name-1", "1"),
        (5, True, bytes([3]), HTTPStatus.OK, "user1@cactus.example.com", "ALL-01", "name-2", "2"),
        (6, True, bytes([1]), HTTPStatus.NOT_FOUND, None, None, None, None),  # Other user
        (99, True, bytes([1]), HTTPStatus.NOT_FOUND, None, None, None, None),  # DNE
    ],
)
async def test_get_run_artifact_access_control(
    mocked_pod: MockedPod,
    client,
    pg_base_config,
    valid_jwt_user1,
    run_id,
    has_finalisation_data: bool,
    pdf_data: bytes | None,
    expected_status,
    expected_user,
    expected_test_id,
    expected_group_name,
    expected_group_id,
):
    """Access control and response headers for artifact download.

    Fixture file_data is not a valid zip, so BadZipFile is caught and the original bytes are served as-is.
    PDF regeneration is not triggered because reporting_data is absent on all fixture artifacts.
    """

    # Arrange
    if has_finalisation_data or pdf_data is not None:
        load_file_store_for_test(
            run_id,
            finalisation_zip_bytes=create_runner_finalisation_zip(has_finalisation_data=True),
            existing_report_bytes=pdf_data,
        )

    # Act
    res = await client.get(f"run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        assert get_zip_arcfile_contents(res.read(), REPORT_FILE_NAME) == pdf_data

        assert res.headers[HEADER_USER_NAME] == expected_user
        assert res.headers[HEADER_TEST_ID] == expected_test_id
        assert res.headers[HEADER_RUN_ID] == str(run_id)
        assert res.headers[HEADER_GROUP_ID] == expected_group_id
        assert res.headers[HEADER_GROUP_NAME] == expected_group_name


@pytest.mark.asyncio
async def test_get_run_artifact_pdf_already_present__no_regeneration(
    mocked_pod: MockedPod, client: AsyncClient, pg_base_config, valid_jwt_user1
):
    """When the artifact zip already contains a PDF, no regeneration is attempted."""

    # Arrange
    run_id = 2
    existing_bytes = b"my pdf"
    load_file_store_for_test(run_id, existing_report_bytes=existing_bytes)

    # Act
    res = await client.get(f"run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == HTTPStatus.OK
    assert get_zip_arcfile_contents(res.read(), REPORT_FILE_NAME) == existing_bytes


@pytest.mark.asyncio
async def test_get_run_artifact_pdf_missing_with_reporting_data__regenerates(
    mocked_pod: MockedPod,
    client: AsyncClient,
    pg_base_config,
    valid_jwt_user1,
    reporting_data_json: str,
    reporting_data_version: int,
):
    """When the PDF is absent and reporting data is present, the PDF is generated and saved."""

    # Arrange
    run_id = 2
    load_file_store_for_test(
        run_id,
        finalisation_zip_bytes=create_runner_finalisation_zip(
            has_finalisation_data=True, reporting_data_version_json=(reporting_data_version, reporting_data_json)
        ),
        existing_report_bytes=None,
    )
    settings = get_current_settings()
    assert not run_report_exists(settings.file_store_path, run_id), "Should NOT exist"

    # Act
    res = await client.get(f"run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == HTTPStatus.OK
    actual_pdf_data = get_zip_arcfile_contents(res.read(), REPORT_FILE_NAME)
    assert_pdf_file(actual_pdf_data)
    assert run_report_exists(settings.file_store_path, run_id), "Should now exist"


@pytest.mark.asyncio
async def test_get_run_artifact_pdf_missing_no_reporting_data__warns_and_serves_original(
    mocked_pod: MockedPod, client, pg_base_config, valid_jwt_user1
):
    """When the PDF is absent and there is no reporting data, a warning is logged and the original artifact provided."""
    run_id = 2  # artifact_id=1
    load_file_store_for_test(
        run_id,
        finalisation_zip_bytes=create_runner_finalisation_zip(has_finalisation_data=True),
        existing_report_bytes=None,
    )

    res = await client.get(f"run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK
    returned_zip_data = res.read()
    assert get_zip_arcfile_contents(returned_zip_data, REPORT_FILE_NAME) is None, "No data for PDF"
    assert get_zip_arcfile_contents(returned_zip_data, ERROR_FILE_NAME) is not None
    for arcname, arcdata in TEST_FINALISATION_DATA:
        assert get_zip_arcfile_contents(returned_zip_data, arcname) == arcdata


@pytest.mark.asyncio
async def test_get_run_artifact_pdf_missing_regeneration_fails__serves_original(
    mocked_pod: MockedPod,
    client: AsyncClient,
    pg_base_config,
    valid_jwt_user1,
    reporting_data_json: str,
    reporting_data_version: int,
):
    """When PDF regeneration raises, the original artifact is still served."""

    # Arrange
    run_id = 2
    load_file_store_for_test(
        run_id,
        finalisation_zip_bytes=create_runner_finalisation_zip(
            has_finalisation_data=True, reporting_data_version_json=(reporting_data_version, reporting_data_json)
        ),
        existing_report_bytes=None,
    )

    # Act
    with patch("cactus_orchestrator.artifact.generate_pdf_report", side_effect=Exception("generation failed")):
        res = await client.get(f"run/{run_id}/artifact", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    assert res.status_code == HTTPStatus.OK
    returned_zip_data = res.read()
    assert get_zip_arcfile_contents(returned_zip_data, REPORT_FILE_NAME) is None, "No data for PDF"
    assert get_zip_arcfile_contents(returned_zip_data, ERROR_FILE_NAME) is not None
    for arcname, arcdata in TEST_FINALISATION_DATA:
        assert get_zip_arcfile_contents(returned_zip_data, arcname) == arcdata


@pytest.mark.asyncio
async def test_spawn_teststack_with_playlist(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    subscription_domain = "playlist.test"
    run_group_id = 1

    mocked_pod.health.return_value = True
    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        run_group.is_static_uri = False

        await session.commit()

    # Act - Create playlist with multiple tests
    req = InitRunRequest(test_procedure_ids=[TestProcedureId.ALL_01, TestProcedureId.ALL_02])
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CREATED
    response_model: InitRunResponse = InitRunResponse.from_json(res.text)
    assert os.environ["CACTUS_FQDN"] in response_model.test_url
    assert response_model.playlist_execution_id is not None
    assert response_model.playlist_runs is not None
    assert len(response_model.playlist_runs) == 2

    # Check playlist run details - order is implicit in array position
    assert response_model.playlist_runs[0].test_procedure_id == TestProcedureId.ALL_01.value
    assert response_model.playlist_runs[1].test_procedure_id == TestProcedureId.ALL_02.value

    # Check teststack - only ONE teststack should be created
    mocked_pod.create_pod_run.assert_awaited_once()
    mocked_pod.init.assert_awaited_once()

    # The runner only ever sees the single, currently-active test - even for playlists. Subsequent tests are
    # sent one at a time via /next-test on advancement.
    run_request = mocked_pod.init.call_args_list[0].kwargs["run_request"]
    assert isinstance(run_request, RunRequest)
    assert run_request.test_definition.test_procedure_id == TestProcedureId.ALL_01

    # DB - all runs created with correct statuses
    async with generate_async_session(pg_base_config) as session:
        from cactus_orchestrator.crud import select_playlist_runs

        playlist_runs = await select_playlist_runs(session, response_model.playlist_execution_id)
        assert len(playlist_runs) == 2
        assert playlist_runs[0].run_status == RunStatus.initialised  # First run
        assert playlist_runs[1].run_status == RunStatus.initialised  # Second run
        assert playlist_runs[0].pod_name
        assert all(r.pod_name == playlist_runs[0].pod_name for r in playlist_runs)  # Same pod
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        assert run_group.certificate_id is not None
        assert all(r.certificate_id == run_group.certificate_id for r in playlist_runs)

    await assert_audit_logs(
        pg_base_config, [(1, AuditChangeType.RUN_CREATED, [r.run_id for r in response_model.playlist_runs])]
    )


@pytest.mark.asyncio
async def test_backwards_compatibility_single_run(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    subscription_domain = "single.test"
    run_group_id = 1

    mocked_pod.health.return_value = True
    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = subscription_domain

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        run_group.is_static_uri = False

        await session.commit()

    # Act - Use the singular test_procedure_id field (single-test, backwards compatible request shape)
    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )

    # Assert
    assert res.status_code == HTTPStatus.CREATED
    response_model = InitRunResponse.from_json(res.text)
    assert response_model.playlist_execution_id is None
    assert response_model.playlist_runs is None or len(response_model.playlist_runs) == 0

    # Verify RunnerClient.initialise received a single RunRequest
    mocked_pod.init.assert_awaited_once()
    run_request = mocked_pod.init.call_args_list[0].kwargs["run_request"]
    assert isinstance(run_request, RunRequest)

    # DB - run should have NULL playlist fields
    async with generate_async_session(pg_base_config) as session:
        run = (await session.execute(select(Run).where(Run.run_id == response_model.run_id))).scalar_one()
        assert run.playlist_execution_id is None
        assert run.playlist_order is None
        assert run.testprocedure_id == TestProcedureId.ALL_01.value


async def create_playlist_for_test(
    client,
    mocked_pod: MockedPod,
    pg_base_config,
    client_cert_pem_bytes: bytes,
    valid_jwt: str,
    test_procedure_ids: list[TestProcedureId],
    run_group_id: int = 1,
) -> InitRunResponse:
    """Helper to set up podman mocks, configure user/run_group, and create a playlist."""
    mocked_pod.health.return_value = True
    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        user = (await session.execute(select(User).where(User.user_id == 1))).scalar_one()
        user.subscription_domain = "playlist.test"

        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == run_group_id))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        run_group.is_static_uri = False

        await session.commit()

    req = InitRunRequest(test_procedure_ids=[str(tpid) for tpid in test_procedure_ids])
    res = await client.post(
        f"/run_group/{run_group_id}/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt}"}
    )
    assert res.status_code == HTTPStatus.CREATED
    return InitRunResponse.from_json(res.text)


@pytest.mark.asyncio
async def test_playlist_finalize_advances_to_next_test(
    client, mocked_pod: MockedPod, finalisation_zip_bytes, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    second_run_id = response_model.playlist_runs[1].run_id

    # Update first run to started status
    async with generate_async_session(pg_base_config) as session:
        await session.execute(update(Run).where(Run.run_id == first_run_id).values(run_status=RunStatus.started))
        await session.commit()

    mocked_pod.finalize.return_value = finalisation_zip_bytes
    mocked_pod.status.return_value = generate_class_instance(RunnerStatus, step_status={})
    mocked_pod.next_test.return_value = generate_class_instance(InitResponseBody, is_started=True)

    # Finalize first run
    response = await client.post(
        f"/run/{first_run_id}/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK

    # Assert - teststack should NOT be torn down, second run should be started via an explicit /next-test call
    mocked_pod.destroy_pod_resources.assert_not_awaited()
    mocked_pod.next_test.assert_awaited_once()
    next_run_request = mocked_pod.next_test.call_args_list[0].args[1]
    assert next_run_request.test_definition.test_procedure_id == TestProcedureId.ALL_02
    assert next_run_request.run_id == str(second_run_id)

    async with generate_async_session(pg_base_config) as session:
        first_run = (await session.execute(select(Run).where(Run.run_id == first_run_id))).scalar_one()
        second_run = (await session.execute(select(Run).where(Run.run_id == second_run_id))).scalar_one()

        assert first_run.run_status == RunStatus.finalised_by_client
        assert second_run.run_status == RunStatus.started  # Advanced to next test

    await assert_audit_logs(
        pg_base_config,
        [
            (1, AuditChangeType.RUN_CREATED, [first_run_id, second_run_id]),
            (1, AuditChangeType.RUN_FINALISED, [first_run_id]),
            (1, AuditChangeType.RUN_UPDATED, [second_run_id]),
        ],
    )


@pytest.mark.asyncio
async def test_playlist_finalize_teardown_on_last_test(
    client, mocked_pod: MockedPod, finalisation_zip_bytes, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    second_run_id = response_model.playlist_runs[1].run_id

    # Set up state: first run already finalized, second run is active
    async with generate_async_session(pg_base_config) as session:
        await session.execute(
            update(Run).where(Run.run_id == first_run_id).values(run_status=RunStatus.finalised_by_client)
        )
        await session.execute(update(Run).where(Run.run_id == second_run_id).values(run_status=RunStatus.started))
        await session.commit()

    mocked_pod.finalize.return_value = finalisation_zip_bytes
    mocked_pod.status.return_value = generate_class_instance(RunnerStatus, step_status={})

    # Finalize last run
    response = await client.post(
        f"/run/{second_run_id}/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK

    # Assert - there is no next playlist entry, so /next-test is never called and the teststack is torn down
    mocked_pod.create_pod_run.assert_awaited_once()
    mocked_pod.next_test.assert_not_awaited()
    mocked_pod.destroy_pod_resources.assert_awaited_once()

    async with generate_async_session(pg_base_config) as session:
        second_run = (await session.execute(select(Run).where(Run.run_id == second_run_id))).scalar_one()
        assert second_run.run_status == RunStatus.finalised_by_client


@pytest.mark.asyncio
async def test_delete_playlist_run_deletes_all_siblings(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02, TestProcedureId.ALL_03],
    )
    assert response_model.playlist_runs is not None
    run_ids = [r.run_id for r in response_model.playlist_runs]

    # Verify runs exist
    async with generate_async_session(pg_base_config) as session:
        runs = (await session.execute(select(Run).where(Run.run_id.in_(run_ids)))).scalars().all()
        assert len(runs) == 3

    # Delete the second run (middle of playlist)
    response = await client.delete(f"/run/{run_ids[1]}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert response.status_code == HTTPStatus.NO_CONTENT

    # Assert - teststack should be torn down
    mocked_pod.create_pod_run.assert_awaited_once()

    # All runs should be deleted
    async with generate_async_session(pg_base_config) as session:
        remaining_runs = (await session.execute(select(Run).where(Run.run_id.in_(run_ids)))).scalars().all()
        assert len(remaining_runs) == 0

    await assert_audit_logs(
        pg_base_config, [(1, AuditChangeType.RUN_CREATED, run_ids), (1, AuditChangeType.RUN_DELETED, run_ids)]
    )


@pytest.mark.asyncio
async def test_get_individual_run_returns_playlist_runs(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02, TestProcedureId.ALL_03],
    )

    # Get first run details
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    response = await client.get(f"/run/{first_run_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert response.status_code == HTTPStatus.OK

    run_response = RunResponse.from_json(response.text)
    assert run_response.playlist_execution_id is not None
    assert run_response.playlist_order == 0
    assert run_response.playlist_runs is not None
    assert len(run_response.playlist_runs) == 3


@pytest.mark.asyncio
async def test_start_run_rejects_out_of_order_playlist_run(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    second_run_id = response_model.playlist_runs[1].run_id

    # Try to start the second run while first is still active
    response = await client.post(f"/run/{second_run_id}", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Should be rejected with CONFLICT
    assert response.status_code == HTTPStatus.CONFLICT
    assert str(first_run_id) in response.text


@pytest.mark.asyncio
async def test_playlist_finalize_next_test_error_falls_back_to_teardown(
    client, mocked_pod: MockedPod, finalisation_zip_bytes, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    """If the runner rejects /next-test (e.g. a mismatch, or it's unreachable), the orchestrator tears down
    rather than leaving the playlist stuck."""
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id

    async with generate_async_session(pg_base_config) as session:
        await session.execute(update(Run).where(Run.run_id == first_run_id).values(run_status=RunStatus.started))
        await session.commit()

    mocked_pod.finalize.return_value = finalisation_zip_bytes
    mocked_pod.status.return_value = generate_class_instance(RunnerStatus, step_status={})
    mocked_pod.next_test.side_effect = RunnerClientError("boom", http_status_code=HTTPStatus.CONFLICT)

    response = await client.post(
        f"/run/{first_run_id}/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK

    mocked_pod.destroy_pod_resources.assert_awaited_once()

    await assert_audit_logs(
        pg_base_config,
        [
            (1, AuditChangeType.RUN_CREATED, [r.run_id for r in response_model.playlist_runs]),
            (1, AuditChangeType.RUN_FINALISED, [first_run_id]),
        ],
    )


@pytest.mark.asyncio
async def test_finalise_playlist_audit_logs(
    client, mocked_pod: MockedPod, finalisation_zip_bytes, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    """Finalising an entire playlist skips the remaining runs. Repeating the request is a no-op for the DB"""
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02, TestProcedureId.ALL_03],
    )
    assert response_model.playlist_runs is not None
    run_ids = [r.run_id for r in response_model.playlist_runs]
    mocked_pod.finalize.return_value = finalisation_zip_bytes

    for _ in range(2):
        response = await client.post(
            f"/run/{run_ids[0]}/finalise_playlist", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
        )
        assert response.status_code == HTTPStatus.OK

    async with generate_async_session(pg_base_config) as session:
        runs = (await session.execute(select(Run).where(Run.run_id.in_(run_ids)).order_by(Run.run_id))).scalars().all()
    assert [r.run_status for r in runs] == [RunStatus.finalised_by_client, RunStatus.skipped, RunStatus.skipped]

    await assert_audit_logs(
        pg_base_config,
        [
            (1, AuditChangeType.RUN_CREATED, run_ids),
            (1, AuditChangeType.RUN_FINALISED, run_ids[:1]),
            (1, AuditChangeType.RUN_UPDATED, run_ids[1:]),
        ],
    )


async def _get_playlist_run_response(client, valid_jwt: str, run_id: int) -> RunResponse:
    response = await client.get(f"/run/{run_id}", headers={"Authorization": f"Bearer {valid_jwt}"})
    assert response.status_code == HTTPStatus.OK
    return RunResponse.from_json(response.text)


@pytest.mark.asyncio
async def test_update_playlist_replaces_upcoming_tail(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02, TestProcedureId.ALL_03],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    old_upcoming_run_ids = {r.run_id for r in response_model.playlist_runs[1:]}

    req = UpdatePlaylistRequest(
        test_procedure_ids=[TestProcedureId.ALL_04],
        expected_active_run_id=first_run_id,
    )
    response = await client.post(
        f"/run/{first_run_id}/playlist",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )
    assert response.status_code == HTTPStatus.OK
    response_model = UpdatePlaylistResponse.from_json(response.text)

    # No runner interaction - this is a pure DB operation
    mocked_pod.next_test.assert_not_awaited()

    assert [r.test_procedure_id for r in response_model.playlist_runs] == [
        TestProcedureId.ALL_01.value,
        TestProcedureId.ALL_04.value,
    ]
    new_run_ids = {r.run_id for r in response_model.playlist_runs}
    # Old upcoming run_ids do not survive the edit (delete-and-recreate)
    assert new_run_ids.isdisjoint(old_upcoming_run_ids)
    assert first_run_id in new_run_ids

    # Reflected when fetching the (still-active) first run too
    run_response = await _get_playlist_run_response(client, valid_jwt_user1, first_run_id)
    assert run_response.playlist_runs is not None
    assert len(run_response.playlist_runs) == 2

    await assert_audit_logs(
        pg_base_config,
        [
            (1, AuditChangeType.RUN_CREATED, [first_run_id, *old_upcoming_run_ids]),
            (1, AuditChangeType.RUN_DELETED, list(old_upcoming_run_ids)),
            (1, AuditChangeType.RUN_CREATED, list(new_run_ids - {first_run_id})),
        ],
    )


async def _reassign_run_group_1_to_new_certificate(pg_config, client, valid_jwt: str) -> int:
    """Creates a new (device) certificate for user 1 and assigns it to run group 1 via the API. Returns its id"""
    async with generate_async_session(pg_config) as session:
        new_cert = Certificate(
            user_id=1,
            name="replacement",
            is_device_cert=True,
            certificate_pem=b"replacement-pem",
            generated_at=datetime.now(UTC),
        )
        session.add(new_cert)
        await session.flush()
        new_cert_id = new_cert.certificate_id
        await session.commit()

    # Allowed even though run group 1 has active runs
    res = await client.put(
        "/run_group/1/certificate",
        content=RunGroupCertificateAssignRequest(certificate_id=new_cert_id).to_json(),
        headers={"Authorization": f"Bearer {valid_jwt}"},
    )
    assert res.status_code == HTTPStatus.OK, res.text
    return new_cert_id


@pytest.mark.parametrize("unassign", [True, False])
@pytest.mark.asyncio
async def test_playlist_uses_run_certificate_after_run_group_reassignment(
    client,
    mocked_pod: MockedPod,
    finalisation_zip_bytes,
    pg_base_config,
    client_cert_pem_bytes,
    valid_jwt_user1,
    unassign: bool,
):
    """Changing a run group's certificate mid playlist should NOT affect the playlist's remaining runs (advancement OR
    updates to the upcoming tail)"""
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02, TestProcedureId.ALL_03],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    async with generate_async_session(pg_base_config) as session:
        original_cert_id = (
            await session.execute(select(Run.certificate_id).where(Run.run_id == first_run_id))
        ).scalar_one()
        await session.execute(update(Run).where(Run.run_id == first_run_id).values(run_status=RunStatus.started))
        await session.commit()
    assert original_cert_id is not None

    if unassign:
        res = await client.delete("/run_group/1/certificate", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
        assert res.status_code == HTTPStatus.OK, res.text
    else:
        new_cert_id = await _reassign_run_group_1_to_new_certificate(pg_base_config, client, valid_jwt_user1)
        assert new_cert_id != original_cert_id

    # Replace the upcoming tail - the new runs should still use the playlist's certificate
    req = UpdatePlaylistRequest(test_procedure_ids=[TestProcedureId.ALL_04], expected_active_run_id=first_run_id)
    response = await client.post(
        f"/run/{first_run_id}/playlist", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK, response.text
    playlist_runs = UpdatePlaylistResponse.from_json(response.text).playlist_runs
    second_run_id = playlist_runs[1].run_id
    run_response = await _get_playlist_run_response(client, valid_jwt_user1, second_run_id)
    assert run_response.certificate_id == original_cert_id

    # Advance the playlist - the original certificate should be sent to the runner
    mocked_pod.finalize.return_value = finalisation_zip_bytes
    mocked_pod.status.return_value = generate_class_instance(RunnerStatus, step_status={})
    mocked_pod.next_test.return_value = generate_class_instance(InitResponseBody, is_started=True)
    response = await client.post(
        f"/run/{first_run_id}/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK

    mocked_pod.destroy_pod_resources.assert_not_awaited()
    mocked_pod.next_test.assert_awaited_once()
    next_run_request = mocked_pod.next_test.call_args_list[0].args[1]
    assert next_run_request.run_id == str(second_run_id)
    assert next_run_request.test_definition.test_procedure_id == TestProcedureId.ALL_04
    assert next_run_request.run_group.test_certificates.device == client_cert_pem_bytes.decode()
    assert next_run_request.run_group.test_certificates.aggregator is None


@pytest.mark.asyncio
async def test_playlist_finalize_next_run_without_certificate_falls_back_to_teardown(
    client, mocked_pod: MockedPod, finalisation_zip_bytes, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    """If the next run has lost its certificate (eg legacy data) - advancement isn't possible so teardown"""
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    second_run_id = response_model.playlist_runs[1].run_id
    async with generate_async_session(pg_base_config) as session:
        await session.execute(update(Run).where(Run.run_id == first_run_id).values(run_status=RunStatus.started))
        await session.execute(update(Run).where(Run.run_id == second_run_id).values(certificate_id=None))
        await session.commit()

    mocked_pod.finalize.return_value = finalisation_zip_bytes
    mocked_pod.status.return_value = generate_class_instance(RunnerStatus, step_status={})

    response = await client.post(
        f"/run/{first_run_id}/finalise", headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert response.status_code == HTTPStatus.OK
    mocked_pod.next_test.assert_not_awaited()
    mocked_pod.destroy_pod_resources.assert_awaited_once()


@pytest.mark.asyncio
async def test_update_playlist_stale_expected_active_run_id_returns_409(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id
    second_run_id = response_model.playlist_runs[1].run_id

    req = UpdatePlaylistRequest(
        test_procedure_ids=[TestProcedureId.ALL_03],
        expected_active_run_id=second_run_id,  # wrong - first_run_id is still active
    )
    response = await client.post(
        f"/run/{first_run_id}/playlist",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )
    assert response.status_code == HTTPStatus.CONFLICT

    await assert_audit_logs(pg_base_config, [(1, AuditChangeType.RUN_CREATED, [first_run_id, second_run_id])])


@pytest.mark.asyncio
async def test_update_playlist_non_playlist_run_returns_400(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    mocked_pod.health.return_value = True
    mocked_pod.init.return_value = generate_class_instance(InitResponseBody, is_started=False)

    async with generate_async_session(pg_base_config) as session:
        run_group = (await session.execute(select(RunGroup).where(RunGroup.run_group_id == 1))).scalar_one()
        await assign_test_certificate(session, run_group, client_cert_pem_bytes, True)
        run_group.is_static_uri = False
        await session.commit()

    req = InitRunRequest(test_procedure_id=TestProcedureId.ALL_01)
    res = await client.post(
        "/run_group/1/run", content=req.to_json(), headers={"Authorization": f"Bearer {valid_jwt_user1}"}
    )
    assert res.status_code == HTTPStatus.CREATED
    single_run_id = InitRunResponse.from_json(res.text).run_id

    req = UpdatePlaylistRequest(test_procedure_ids=[TestProcedureId.ALL_02], expected_active_run_id=single_run_id)
    response = await client.post(
        f"/run/{single_run_id}/playlist",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST


@pytest.mark.asyncio
async def test_update_playlist_invalid_test_procedure_id_returns_400(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id

    req = UpdatePlaylistRequest(test_procedure_ids=["NOT-A-TEST"], expected_active_run_id=first_run_id)
    response = await client.post(
        f"/run/{first_run_id}/playlist",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )
    assert response.status_code == HTTPStatus.BAD_REQUEST

    # Playlist is unchanged
    async with generate_async_session(pg_base_config) as session:
        runs = (
            (await session.execute(select(Run).where(Run.run_id.in_([r.run_id for r in response_model.playlist_runs]))))
            .scalars()
            .all()
        )
        assert len(runs) == 2


@pytest.mark.asyncio
async def test_update_playlist_retry_failed_test(
    client, mocked_pod: MockedPod, pg_base_config, client_cert_pem_bytes, valid_jwt_user1
):
    """Retrying a completed-failed test is just inserting the same test_procedure_id at the front of the tail -
    duplicate test_procedure_id within one playlist is legal."""
    response_model = await create_playlist_for_test(
        client,
        mocked_pod,
        pg_base_config,
        client_cert_pem_bytes,
        valid_jwt_user1,
        [TestProcedureId.ALL_01, TestProcedureId.ALL_02],
    )
    assert response_model.playlist_runs is not None
    first_run_id = response_model.playlist_runs[0].run_id

    req = UpdatePlaylistRequest(
        test_procedure_ids=[TestProcedureId.ALL_01, TestProcedureId.ALL_02],
        expected_active_run_id=first_run_id,
    )
    response = await client.post(
        f"/run/{first_run_id}/playlist",
        content=req.to_json(),
        headers={"Authorization": f"Bearer {valid_jwt_user1}"},
    )
    assert response.status_code == HTTPStatus.OK
    response_model = UpdatePlaylistResponse.from_json(response.text)
    assert [r.test_procedure_id for r in response_model.playlist_runs] == [
        TestProcedureId.ALL_01.value,
        TestProcedureId.ALL_01.value,
        TestProcedureId.ALL_02.value,
    ]


@pytest.mark.parametrize(
    "run_id, handled, expected_status",
    [
        (1, True, HTTPStatus.OK),
        (1, False, HTTPStatus.OK),
        (5, True, HTTPStatus.OK),
        (5, False, HTTPStatus.OK),
        (2, None, HTTPStatus.GONE),
        (6, None, HTTPStatus.NOT_FOUND),
        (99, None, HTTPStatus.NOT_FOUND),
    ],
)
@pytest.mark.asyncio
async def test_proceed_proxy(
    client, mocked_pod: MockedPod, pg_base_config, valid_jwt_user1, run_id, handled, expected_status
):
    """Does fetching the run request list work under common conditions"""

    # Act
    expected_proceed_data = ProceedResponse(handled=handled)
    mocked_pod.proceed.return_value = expected_proceed_data

    res = await client.get(f"/run/{run_id}/proceed", headers={"Authorization": f"Bearer {valid_jwt_user1}"})

    # Assert
    assert res.status_code == expected_status
    if expected_status == HTTPStatus.OK:
        actual_proceed_data = ProceedResponse.from_json(res.text)
        assert actual_proceed_data == expected_proceed_data
        mocked_pod.proceed.assert_called_once()
    else:
        mocked_pod.proceed.assert_not_called()


@pytest.mark.asyncio
async def test_get_run_power_limit_chart_run_not_found(client, pg_base_config, valid_jwt_user1):
    res = await client.get("/run/99/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.asyncio
async def test_get_run_power_limit_chart_no_artifact(client, pg_base_config, valid_jwt_user1):
    """Run 1 exists and belongs to user1 but has no artifact."""
    res = await client.get("/run/1/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.asyncio
@patch("cactus_orchestrator.api.run.generate_power_limit_chart", return_value=None)
async def test_get_run_power_limit_chart_insufficient_data(mock_chart, client, pg_base_config, valid_jwt_user1):
    """Returns 404 when chart generation returns None (no DER data in artifact)."""
    res = await client.get("/run/5/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.NOT_FOUND


@pytest.mark.parametrize(
    "deploy_releases, expected_tag",
    [
        ([], None),  # Run predates deploy release tracking
        # Run 5 was created at 2024-01-01T00:05:00Z - the release live then is passed (not a later one)
        ([("197", datetime(2024, 1, 1, tzinfo=UTC)), ("198", datetime(2024, 1, 1, 0, 6, tzinfo=UTC))], "197"),
    ],
)
@pytest.mark.asyncio
@patch("cactus_orchestrator.api.run.generate_power_limit_chart", return_value="<html>chart</html>")
async def test_get_run_power_limit_chart_ok(
    mock_chart, client, pg_base_config, valid_jwt_user1, deploy_releases, expected_tag
):
    """Returns 200 text/html when chart generation succeeds, passing the deploy release live when the run was created"""
    async with generate_async_session(pg_base_config) as session:
        session.add_all(DeployRelease(release_tag=tag, created_at=at) for tag, at in deploy_releases)
        await session.commit()

    res = await client.get("/run/5/power_limit_chart", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.OK
    assert res.headers["content-type"].startswith("text/html")
    assert "<html>chart</html>" in res.text
    assert mock_chart.call_args.kwargs["deploy_release_tag"] == expected_tag


@pytest.mark.parametrize(
    "query_params, expected_status_code, expected_run_count, jwt",
    [
        ("?passed=true", HTTPStatus.OK, 2, "valid_jwt_user1"),
        ("?passed=false", HTTPStatus.BAD_REQUEST, None, "valid_jwt_user1"),
        ("", HTTPStatus.BAD_REQUEST, None, "valid_jwt_user1"),
        ("?passed=true", HTTPStatus.OK, 0, "valid_jwt_user2"),
    ],
)
@pytest.mark.asyncio
async def test_get_run_list(
    query_params: str,
    expected_status_code: HTTPStatus,
    expected_run_count: int | None,
    jwt: str,
    client,
    pg_base_config,
    valid_jwt_user1,
    valid_jwt_user2,
):

    res = await client.get(f"/run{query_params}", headers={"Authorization": f"Bearer {eval(jwt)}"})
    assert res.status_code == expected_status_code
    if expected_status_code == HTTPStatus.OK:
        runs = RunResponse.from_json(res.text)
        assert isinstance(runs, list)
        assert len(runs) == expected_run_count
        assert all(not r.is_sandbox for r in runs)


@pytest.mark.asyncio
async def test_get_run_list_excludes_sandbox_runs(client, pg_base_config, valid_jwt_user1):
    """Sandbox runs are never eligible for compliance - so they must never be listed as a "passed" run"""
    res = await client.get("/run?passed=true", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.OK
    passed_run_ids = {r.run_id for r in RunResponse.from_json(res.text)}
    assert len(passed_run_ids) > 0

    sandbox_run_id = min(passed_run_ids)
    async with generate_async_session(pg_base_config) as session:
        await session.execute(update(Run).where(Run.run_id == sandbox_run_id).values(is_sandbox=True))
        await session.commit()

    res = await client.get("/run?passed=true", headers={"Authorization": f"Bearer {valid_jwt_user1}"})
    assert res.status_code == HTTPStatus.OK
    assert {r.run_id for r in RunResponse.from_json(res.text)} == passed_run_ids - {sandbox_run_id}
