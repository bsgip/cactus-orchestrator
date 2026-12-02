import io
import logging
import zipfile
from datetime import UTC, datetime
from http import HTTPStatus
from typing import Annotated
from uuid import uuid4

from cactus_runner.client import ClientSession, ClientTimeout, RunnerClient, RunnerClientError
from cactus_runner.models import ReportingData_v1
from cactus_schema.orchestrator import (
    HEADER_GROUP_ID,
    HEADER_GROUP_NAME,
    HEADER_RUN_ID,
    HEADER_TEST_ID,
    HEADER_USER_NAME,
    InitRunRequest,
    InitRunResponse,
    Pagination,
    PlaylistRunInfo,
    ProceedResponse,
    RunArtifactMultipleRequest,
    RunResponse,
    RunTestProcedureResponse,
    StartRunResponse,
    UpdatePlaylistRequest,
    UpdatePlaylistResponse,
    uri,
)
from cactus_schema.runner import (
    RequestData,
    RequestList,
    RunnerStatus,
    RunRequest,
    TestCertificates,
    TestConfig,
    TestDefinition,
    TestUser,
)
from cactus_schema.runner import RunGroup as RunRequestRunGroup
from cactus_test_definitions import CSIPAusVersion
from cactus_test_definitions.client.test_procedures import TestProcedureId, get_yaml_contents
from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi_async_sqlalchemy import db
from sqlalchemy.ext.asyncio import AsyncSession

from cactus_orchestrator.api.common import (
    envoy_dcap_uri,
    map_run_status_to_run_status_response,
    map_run_to_run_response,
    select_user_or_raise,
    select_user_run_group_or_raise,
    select_user_run_group_run_or_raise,
)
from cactus_orchestrator.api.pagination import PageParams, build_page
from cactus_orchestrator.artifact import fetch_run_artifact_zip, fetch_run_reporting_data_json
from cactus_orchestrator.audit import audit_log
from cactus_orchestrator.auth import AuthPerm, UserContext, jwt_validator
from cactus_orchestrator.chart import generate_power_limit_chart
from cactus_orchestrator.crud import (
    ACTIVE_RUN_STATUSES,
    count_runs_for_group,
    delete_runs,
    delete_upcoming_playlist_runs,
    insert_playlist_runs,
    insert_playlist_tail_runs,
    insert_run_for_run_group,
    select_certificate,
    select_deploy_release_at,
    select_next_playlist_run,
    select_passed_runs_for_user,
    select_playlist_runs,
    select_playlist_runs_for_update,
    select_playlist_runs_with_status,
    select_runs_for_group,
    select_runs_for_user,
    update_run_as_finalised,
    update_run_run_status,
)
from cactus_orchestrator.filestore import (
    save_run_finalisation,
)
from cactus_orchestrator.model import (
    SANDBOX_TEST_PROCEDURE_ID,
    AuditChangeType,
    Certificate,
    Run,
    RunGroup,
    RunStatus,
    User,
)
from cactus_orchestrator.pod.manager import create_pod_run, destroy_pod_resources, ensure_images
from cactus_orchestrator.pod.models import PodPKI, PodResources, PodRoutes
from cactus_orchestrator.reporting.generate import parse_reporting_data
from cactus_orchestrator.settings import CactusOrchestratorError, CactusOrchestratorSettings, get_current_settings

logger = logging.getLogger(__name__)


router = APIRouter()


def _build_run_request(
    run: Run, run_group: RunGroup, user: User, cert: Certificate | None, sandbox_yaml: str | None = None
) -> RunRequest:
    """Build the RunRequest for a specific run - used both at init and at each playlist advancement.

    cert must be the Certificate referenced by run.certificate_id (with certificate_pem populated)

    sandbox_yaml must be set (and only set) for sandbox runs (Run.is_sandbox) - it is used as the test definition"""
    if cert is None or run.certificate_id is None:
        raise CactusOrchestratorError(f"Run {run.run_id} has no certificate - cannot build a RunRequest")
    if cert.certificate_id != run.certificate_id:
        raise CactusOrchestratorError(
            f"Run {run.run_id} uses certificate {run.certificate_id} but was given {cert.certificate_id}"
        )
    if run.is_sandbox != (sandbox_yaml is not None):
        raise CactusOrchestratorError(
            f"Run {run.run_id} has is_sandbox={run.is_sandbox} but sandbox_yaml set={sandbox_yaml is not None}"
        )
    cert_pem = cert.certificate_pem.decode()
    if sandbox_yaml is not None:
        test_definition = TestDefinition(test_procedure_id=SANDBOX_TEST_PROCEDURE_ID, yaml_definition=sandbox_yaml)
    else:
        test_procedure_id = TestProcedureId(run.testprocedure_id)
        test_definition = TestDefinition(
            test_procedure_id=test_procedure_id, yaml_definition=get_yaml_contents(test_procedure_id)
        )
    return RunRequest(
        run_id=str(run.run_id),
        test_definition=test_definition,
        run_group=RunRequestRunGroup(
            run_group_id=str(run_group.run_group_id),
            name=run_group.name,
            csip_aus_version=CSIPAusVersion(run_group.csip_aus_version),
            test_certificates=TestCertificates(
                aggregator=None if cert.is_device_cert else cert_pem,
                device=cert_pem if cert.is_device_cert else None,
            ),
        ),
        test_config=TestConfig(
            pen=user.pen,
            subscription_domain=user.subscription_domain,
            is_static_url=run_group.is_static_uri,
        ),
        test_user=TestUser(user_id=str(user.user_id), name=user.user_name or user.subject_id),
    )


def is_all_criteria_met(reporting_data: ReportingData_v1 | None) -> bool | None:

    if reporting_data is None:
        return None

    # This will include XSD checks
    return all(cr.passed for cr in (reporting_data.check_results if reporting_data.check_results else {}).values())


def get_run_warnings(reporting_data: ReportingData_v1 | None) -> list[dict] | None:

    if reporting_data is None:
        return None

    return [w.to_dict() for w in reporting_data.warnings]


def generate_run_zip_response_for_user(user: User, run: Run, run_group: RunGroup, zip_data: bytes) -> Response:
    """Generates a Response containing the ZIP data but also annotated with various known headers containing extra
    metadata about the run itself"""
    return Response(
        content=zip_data,
        headers={
            HEADER_USER_NAME: user.user_name or user.subject_id,
            HEADER_TEST_ID: str(run.testprocedure_id),
            HEADER_RUN_ID: str(run.run_id),
            HEADER_GROUP_ID: str(run.run_group_id),
            HEADER_GROUP_NAME: run_group.name,
        },
        media_type="application/zip",
    )


@router.get(uri.RunGroupRunList, status_code=HTTPStatus.OK)
async def get_group_runs_paginated(
    run_group_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
    page_params: Annotated[PageParams, Depends()],
    finalised: bool | None = Query(default=None),
    created_after: datetime = Query(default=None),  # noqa: B008
) -> Pagination[RunResponse]:
    # check permissions
    _, run_group = await select_user_run_group_or_raise(db.session, user_context, run_group_id)

    # get runs
    total = await count_runs_for_group(db.session, run_group_id, finalised=finalised, created_at_gte=created_after)
    runs = await select_runs_for_group(
        db.session,
        run_group_id,
        finalised=finalised,
        created_at_gte=created_after,
        offset=page_params.offset,
        limit=page_params.limit,
    )

    settings = get_current_settings()
    if runs:
        resp = [
            map_run_to_run_response(
                settings,
                run,
                PodRoutes.from_run(
                    settings.cactus_fqdn,
                    settings.envoy_prefix,
                    settings.podman_runner_port,
                    PodResources.from_run(settings.podman_network, run),
                    run_group,
                    run,
                    dev_localhost_port_base=settings.dev_runner_localhost_port_base,
                ),
            )
            for run in runs
            if run
        ]
    else:
        resp = []
    return build_page(resp, total, page_params)


@router.post(
    uri.RunGroupRunList,
    status_code=HTTPStatus.CREATED,
)
async def spawn_teststack_and_init_run(  # noqa: C901
    test: InitRunRequest,
    run_group_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
    response: Response,
) -> InitRunResponse:
    """This endpoint sets up a test procedure as requested by client.
    Steps are:
        (1) Create a service/statefulset representing the isolated envoy test environment.
        (2) Init any state in the envoy environment.
        (3) Update the ingress with a path to the envoy environment.

    Supports both single tests and playlists (multiple tests).
    For playlists, all tests share the same teststack and are linked by playlist_execution_id.

    If sandbox_yaml is set - a single "sandbox" run is created (with test procedure id SANDBOX_TEST_PROCEDURE_ID)
    that will execute the supplied YAML test definition. Sandbox runs are ineligible for compliance.
    """
    # Normalize input - support sandbox runs, the old single test and new playlist format
    is_sandbox = test.sandbox_yaml is not None
    if is_sandbox:
        if test.test_procedure_id is not None or test.test_procedure_ids is not None or test.start_index is not None:
            raise HTTPException(
                HTTPStatus.BAD_REQUEST,
                detail="sandbox_yaml cannot be combined with test_procedure_id, test_procedure_ids or start_index",
            )
        if not test.sandbox_yaml or not test.sandbox_yaml.strip():
            raise HTTPException(HTTPStatus.BAD_REQUEST, detail="sandbox_yaml cannot be empty")
        procedure_ids = [SANDBOX_TEST_PROCEDURE_ID]
    elif test.test_procedure_ids:
        procedure_ids = list(test.test_procedure_ids)
    elif test.test_procedure_id:
        procedure_ids = [test.test_procedure_id]
    else:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            detail="Must provide either test_procedure_id or test_procedure_ids",
        )

    is_playlist = len(procedure_ids) > 1
    playlist_execution_id = str(uuid4()) if is_playlist else None
    start_index = test.start_index if test.start_index is not None else 0

    # get user and the preferred certificate
    user, run_group = await select_user_run_group_or_raise(db.session, user_context, run_group_id, with_cert=True)
    cert = run_group.certificate
    if cert is None:
        raise HTTPException(
            HTTPStatus.EXPECTATION_FAILED,
            detail=f"A certificate must be assigned to {run_group_id} {run_group.name} before making a test run.",
        )
    client_cert = x509.load_pem_x509_certificate(cert.certificate_pem)
    if client_cert.not_valid_after_utc < datetime.now(UTC):
        raise HTTPException(
            HTTPStatus.EXPECTATION_FAILED,
            detail="Your certificate has expired. Please regenerate your certificate and try again.",
        )

    # Ensure the CSIP-Aus version images are loaded
    settings = get_current_settings()
    pod_images = settings.images.get(run_group.csip_aus_version)
    if pod_images is None:
        raise HTTPException(
            HTTPStatus.BAD_REQUEST,
            detail=f"RunGroup {run_group.run_group_id} '{run_group.name}' has version '{run_group.csip_aus_version}'"
            + " but this orchestrator has no pod images configured for that version.",
        )
    await ensure_images(settings.podman_socket, pod_images)

    # check for potential conflicts
    if run_group.is_static_uri:
        # Because this is a static URI - we need to make sure there are no running test instances with this value set
        # (otherwise we are going to cause a collision and problems)
        # This is a limitation of enabling static URIs and the user will be warned about it when enabling things
        active_runs = await select_runs_for_group(
            db.session, run_group.run_group_id, finalised=False, created_at_gte=None
        )
        if len(active_runs) > 0:
            run_ids_str = ",".join(str(r.run_id) for r in active_runs)
            raise HTTPException(
                HTTPStatus.CONFLICT,
                detail=f"Static URIs for group {run_group.run_group_id} are enabled therefore only a single run can be active. The following run IDs are still active and will need to be finalised first: {run_ids_str}.",  # noqa: E501
            )

    # Create Run records - either single or playlist
    if is_playlist:
        runs = await insert_playlist_runs(
            db.session,
            run_group_id,
            playlist_execution_id,  # type: ignore  # We know it's not None when is_playlist
            [p for p in procedure_ids],
            cert.is_device_cert,
            start_index,
            certificate_id=cert.certificate_id,
        )
        # First active run is at start_index
        first_run = runs[start_index]
    else:
        first_run = await insert_run_for_run_group(
            db.session,
            run_group_id,
            procedure_ids[0],
            RunStatus.provisioning,
            cert.is_device_cert,
            certificate_id=cert.certificate_id,
            is_sandbox=is_sandbox,
        )
        runs = [first_run]

    pod_resources = PodResources.from_run(settings.podman_network, first_run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        first_run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )

    # Global static utility-server (envoy / DNSP) notification mTLS material - envoy presents this when POSTing
    # notifications (and verifies the OEM webhook's chain to SERCA). Required: pod creation fails without it.
    try:
        pod_pki = PodPKI.from_paths(
            serca_path=settings.cert_serca_path,
            envoy_ee_fullchain_path=settings.cert_envoy_ee_fullchain_path,
            envoy_ee_key_path=settings.cert_envoy_ee_key_path,
        )
    except Exception as exc:
        logger.error(
            f"Failed to load pod PKI. {settings.cert_serca_path=} {settings.cert_envoy_ee_fullchain_path=} {settings.cert_envoy_ee_key_path=}",  # noqa: E501
            exc_info=exc,
        )
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, detail="Internal Server Error") from exc

    # create a new pod
    try:
        pod_name = await create_pod_run(
            settings.podman_socket, pod_images, pod_resources, pod_routes, pod_pki, settings.podman_log_driver
        )
    except Exception as exc:
        logger.error(f"Failed to create new pod for run_group {run_group_id}", exc_info=exc)
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, detail="Internal Server Error") from exc

    # Initialise the runner with the first test only - playlists advance via RunnerClient.next_test
    try:
        # inject initial state with either the device or aggregator cert data
        async with ClientSession(
            base_url=pod_routes.internal_base_url,
            timeout=ClientTimeout(settings.comms_timeout_seconds),
        ) as session:
            run_request = _build_run_request(first_run, run_group, user, cert, sandbox_yaml=test.sandbox_yaml)
            init_result = await RunnerClient.initialise(session=session, run_request=run_request)

    except (CactusOrchestratorError, RunnerClientError) as exc:
        logger.info("Failure to initialise runner. Will teardown any resources.", exc_info=exc)
        await destroy_pod_resources(settings.podman_socket, pod_resources)
        raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR, detail="Internal Server Error") from exc

    # commit DB changes - update first run status and the pod names
    new_run_status = RunStatus.started if init_result.is_started else RunStatus.initialised
    await update_run_run_status(db.session, first_run.run_id, new_run_status)
    for run in runs:
        run.pod_name = pod_name
    audit_log(
        db.session,
        user.user_id,
        AuditChangeType.RUN_CREATED,
        [run.run_id for run in runs],
        f"Created {f'playlist {playlist_execution_id}' if is_playlist else 'sandbox run' if is_sandbox else 'run'}"
        f" in run group {run_group_id}"
        f" for {[str(p) for p in procedure_ids]} using certificate {cert.certificate_id}."
        f" Run {first_run.run_id} is {new_run_status.name}",
    )
    await db.session.commit()

    # set location header
    response.headers["Location"] = f"/run/{first_run.run_id}"

    # Build response with playlist info if applicable
    if is_playlist and runs:
        playlist_runs = [
            PlaylistRunInfo(
                run_id=run.run_id,
                test_procedure_id=run.testprocedure_id,
                status=map_run_status_to_run_status_response(run.run_status),
            )
            for run in runs
        ]
        return InitRunResponse(
            run_id=first_run.run_id,
            test_url=envoy_dcap_uri(pod_routes),
            playlist_execution_id=playlist_execution_id,
            playlist_runs=playlist_runs,
        )
    else:
        return InitRunResponse(run_id=first_run.run_id, test_url=envoy_dcap_uri(pod_routes))


@router.post(
    uri.Run,
    status_code=HTTPStatus.OK,
)
async def start_run(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> StartRunResponse:
    """Request a test run to progress to the execution phase.

    For playlist runs, only the currently active test can be started.
    """
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)

    # For playlist runs, validate this is the current active test
    if run.playlist_execution_id:
        playlist_runs = await select_playlist_runs(db.session, run.playlist_execution_id)
        # Find the first active run in the playlist
        current_active_run = next(
            (r for r in playlist_runs if r.run_status in ACTIVE_RUN_STATUSES),
            None,
        )
        if current_active_run and current_active_run.run_id != run.run_id:
            raise HTTPException(
                status_code=HTTPStatus.CONFLICT,
                detail=f"Cannot start run {run_id}. "
                f"Run {current_active_run.run_id} is the current active test in this playlist.",
            )

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )

    # request runner starts run
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            await RunnerClient.start(s)
        except RunnerClientError as err:
            # Runner uses 412 to indicate unmet app-level preconditions (i.e. init phase steps not completed),
            # we 'proxy' this through.
            if err.http_status_code == HTTPStatus.PRECONDITION_FAILED:
                logger.info(f"Received a precondition failure on start for user {user.user_id} run {run_id}")
                error_message = (
                    "One or more preconditions are incomplete or invalid"
                    if err.error_message is None
                    else err.error_message
                )
                raise HTTPException(HTTPStatus.PRECONDITION_FAILED, error_message) from err

            # raising server error as default
            logger.error(f"Received an unexpected failure on start for user {user.user_id} run {run_id}")
            raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR) from err
        except Exception as err:
            logger.error(f"Unexpected connection error on start for user {user.user_id} run {run_id}")
            raise HTTPException(HTTPStatus.INTERNAL_SERVER_ERROR) from err

    # update status
    await update_run_run_status(session=db.session, run_id=run.run_id, run_status=RunStatus.started)
    audit_log(
        db.session, user.user_id, AuditChangeType.RUN_STARTED, run.run_id, f"Started run of {run.testprocedure_id!r}"
    )
    await db.session.commit()

    return StartRunResponse(test_url=envoy_dcap_uri(pod_routes))


async def finalise_run(
    settings: CactusOrchestratorSettings,
    run: Run,
    url: str,
    session: AsyncSession,
    run_status: RunStatus,
    finalised_at: datetime,
    comms_timeout_seconds: int,
) -> None:
    """Tells a specific run's runner to finalise the test, fetching all output data and updating the run record
    that it is now finalised. Does NOT generate the report data.

    All artifacts from the run will be persisted to the file store / run record itself (as appropriate)

    Most errors will be handled gracefully by degrading the stored data in an attempt to ensure the DB record
    is updated."""
    async with ClientSession(base_url=url, timeout=ClientTimeout(comms_timeout_seconds)) as s:
        # NOTE: we are assuming that files are small, consider streaming to file store
        # if sizes increase.
        try:
            file_data = await RunnerClient.finalize(session=s)
        except Exception as exc:
            logger.error(f"Error finalizing run {run.run_id}", exc_info=exc)
            file_data = None

    # If we were able to finalize - save the data. If not, we will still shut it down - people will be forced to redo
    #
    # NOTE - There is no PDF report generated/saved at this point. If the user goes to download it, then we'll generate
    reporting_data: ReportingData_v1 | None = None
    if file_data:
        save_run_finalisation(settings.file_store_path, run.run_id, file_data)

        raw_reporting_data = fetch_run_reporting_data_json(settings, run.run_id)
        if raw_reporting_data is not None:
            reporting_data = parse_reporting_data(raw_reporting_data.version, raw_reporting_data.raw_json)

    # We need the reporting data to calculate success/failure of the overall run
    all_criteria_met = False
    warnings: list[dict] | None = None
    if reporting_data is not None:
        all_criteria_met = is_all_criteria_met(reporting_data)
        warnings = get_run_warnings(reporting_data)

    await update_run_as_finalised(session, run, run_status, finalised_at, all_criteria_met, warnings)


@router.get(uri.Run, status_code=HTTPStatus.OK)
async def get_individual_run(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> RunResponse:

    # get run
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )

    # Fetch playlist_runs if this is a playlist run
    playlist_runs = None
    if run.playlist_execution_id:
        sibling_runs = await select_playlist_runs_with_status(db.session, run.playlist_execution_id)
        playlist_runs = []
        for r in sibling_runs:
            status = map_run_status_to_run_status_response(r.run_status)
            playlist_runs.append(PlaylistRunInfo(run_id=r.run_id, test_procedure_id=r.testprocedure_id, status=status))

    return map_run_to_run_response(settings, run, pod_routes, playlist_runs)


@router.delete(uri.Run, status_code=HTTPStatus.NO_CONTENT)
async def delete_individual_run(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> None:
    """Delete a run. For playlist runs, this will delete all runs in the playlist
    since they share a teststack."""

    # get user
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    logger.info(f"Delete requested for run {run_id} by user {user.subject_id}")

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)

    # For playlist runs, delete all siblings
    if run.playlist_execution_id:
        playlist_runs = await select_playlist_runs(db.session, run.playlist_execution_id)
        run_ids = [r.run_id for r in playlist_runs]
        # Teardown shared teststack (only need once)
        await destroy_pod_resources(settings.podman_socket, pod_resources)
        # Delete all runs in the playlist
        await delete_runs(db.session, list(playlist_runs))
        audit_log(
            db.session,
            user.user_id,
            AuditChangeType.RUN_DELETED,
            run_ids,
            f"Deleted all runs in playlist {run.playlist_execution_id}",
        )
        logger.info(f"Deleted playlist runs {run_ids} for user {user.subject_id}")
    else:
        if run.run_status in ACTIVE_RUN_STATUSES:
            await destroy_pod_resources(settings.podman_socket, pod_resources)
        await delete_runs(db.session, [run])
        audit_log(
            db.session, user.user_id, AuditChangeType.RUN_DELETED, run_id, f"Deleted run of {run.testprocedure_id!r}"
        )
        logger.info(f"Deleted run {run_id} for user {user.subject_id}")

    await db.session.commit()


@router.post(uri.RunFinalise, status_code=HTTPStatus.OK)
async def finalise_run_and_teardown_teststack(  # noqa: C901
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> Response:
    """Returns 200 and a binary zip stream on success. Returns 201 if the finalize succeeded but there was an error
    fetching the finalized data. This call is idempotent - multiple calls will return the original values without
    updating the database.

    For playlist runs, this will finalize the current test and advance to the next test in the playlist.
    The teststack is only torn down after the last test in the playlist completes.
    """
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    logger.info(f"Finalise requested for run {run_id} by user {user.subject_id}")

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )

    # Don't attempt to cleanup / teardown if this has already been finalised
    if run.run_status in ACTIVE_RUN_STATUSES:
        settings = get_current_settings()

        # finalise - this means telling the runner to stop and fetching all artifacts from the runner service
        await finalise_run(
            settings,
            run,
            pod_routes.internal_base_url,
            db.session,
            RunStatus.finalised_by_client,
            datetime.now(UTC),
            settings.comms_timeout_seconds,
        )
        audit_log(
            db.session,
            user.user_id,
            AuditChangeType.RUN_FINALISED,
            run.run_id,
            f"Finalised run of {run.testprocedure_id!r} all_criteria_met={run.all_criteria_met}",
        )
        await db.session.commit()

        # Handle playlist advancement or teardown
        should_teardown = True
        if run.playlist_execution_id and run.playlist_order is not None:
            # Lock the playlist rows so a playlist update can't interleave with advancement
            await select_playlist_runs_for_update(db.session, run.playlist_execution_id)
            next_run = await select_next_playlist_run(db.session, run.playlist_execution_id, run.playlist_order)
            if next_run:
                async with ClientSession(
                    base_url=pod_routes.internal_base_url,
                    timeout=ClientTimeout(settings.comms_timeout_seconds),
                ) as session:
                    try:
                        # The next run uses the certificate it was created with (NOT the run group's current one)
                        next_cert = (
                            await select_certificate(db.session, next_run.certificate_id)
                            if next_run.certificate_id is not None
                            else None
                        )
                        next_run_request = _build_run_request(next_run, run_group, user, next_cert)
                        next_test_result = await RunnerClient.next_test(session, next_run_request)
                        new_status = RunStatus.started if next_test_result.is_started else RunStatus.initialised
                        await update_run_run_status(db.session, next_run.run_id, new_status)
                        audit_log(
                            db.session,
                            user.user_id,
                            AuditChangeType.RUN_UPDATED,
                            next_run.run_id,
                            f"Playlist {run.playlist_execution_id} advanced from run {run.run_id} to run"
                            f" {next_run.run_id} ({new_status.name})",
                        )
                        await db.session.commit()
                        should_teardown = False
                        logger.info(
                            f"Playlist advanced: run {run.run_id} finalized, next run {next_run.run_id} -> {new_status.name}"  # noqa: E501
                        )
                    except Exception as exc:
                        # Any failure to advance (bad test id, missing cert, runner error) falls back to teardown
                        logger.error(f"Error advancing playlist to next test: {exc}")

        if should_teardown:
            await destroy_pod_resources(settings.podman_socket, pod_resources)

    zip_bytes = await fetch_run_artifact_zip(db.session, settings, run)
    if zip_bytes is None:
        return Response(status_code=HTTPStatus.NO_CONTENT)
    else:
        return generate_run_zip_response_for_user(user, run, run_group, zip_bytes)


@router.post(uri.RunPlaylistFinalise, status_code=HTTPStatus.OK)
async def finalise_playlist(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> Response:
    """Skip all remaining tests in a playlist.

    This will:
    1. Finalize the current test (if active)
    2. Mark all remaining 'initialised' runs as 'skipped'
    3. Teardown the teststack

    Returns the artifact from the current test if available.
    """
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)

    if not run.playlist_execution_id:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Run is not part of a playlist")

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )

    # Finalize current test if it's active
    if run.run_status in ACTIVE_RUN_STATUSES:
        await finalise_run(
            settings,
            run,
            pod_routes.internal_base_url,
            db.session,
            RunStatus.finalised_by_client,
            datetime.now(UTC),
            settings.comms_timeout_seconds,
        )
        audit_log(
            db.session,
            user.user_id,
            AuditChangeType.RUN_FINALISED,
            run.run_id,
            f"Finalised run of {run.testprocedure_id!r} all_criteria_met={run.all_criteria_met}",
        )

    # Mark all remaining initialised runs as skipped (lock rows so a playlist update can't interleave)
    playlist_runs = await select_playlist_runs_for_update(db.session, run.playlist_execution_id)
    skipped_run_ids = [r.run_id for r in playlist_runs if r.run_status == RunStatus.initialised]
    for skipped_run_id in skipped_run_ids:
        await update_run_run_status(db.session, skipped_run_id, RunStatus.skipped)
    if skipped_run_ids:
        audit_log(
            db.session,
            user.user_id,
            AuditChangeType.RUN_UPDATED,
            skipped_run_ids,
            f"Skipped remaining runs in playlist {run.playlist_execution_id}",
        )
    await db.session.commit()

    # Teardown the teststack
    await destroy_pod_resources(settings.podman_socket, pod_resources)
    logger.info(f"Playlist skipped: run {run.run_id} finalized, remaining runs marked as skipped")

    zip_bytes = await fetch_run_artifact_zip(db.session, settings, run)

    if zip_bytes is None:
        return Response(status_code=HTTPStatus.NO_CONTENT)
    else:
        return generate_run_zip_response_for_user(user, run, run_group, zip_bytes)


@router.post(uri.RunPlaylistUpdate, status_code=HTTPStatus.OK)
async def update_playlist(
    run_id: int,
    body: UpdatePlaylistRequest,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> UpdatePlaylistResponse:
    """Replace the upcoming tail of an executing playlist with a new ordered list of tests.

    Pure DB operation - the active and completed runs are untouched and the runner is never contacted.
    Applied by delete-and-recreate: the old upcoming rows are deleted and fresh ones inserted.

    NOTE: pre-creating Run rows for upcoming tests (and editing via delete-and-recreate) is slightly
    janky - a future rework would likely replace this with a first-class Playlist table.
    """
    user, _, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)

    if not run.playlist_execution_id:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="Run is not part of a playlist")

    for procedure_id in body.test_procedure_ids:
        try:
            TestProcedureId(procedure_id)
        except ValueError as err:
            raise HTTPException(
                status_code=HTTPStatus.BAD_REQUEST, detail=f"Unknown test procedure id '{procedure_id}'"
            ) from err

    # Lock the playlist's rows for the duration of the mutation so it cannot interleave with advancement.
    playlist_runs = await select_playlist_runs_for_update(db.session, run.playlist_execution_id)
    current_active_run = next((r for r in playlist_runs if r.run_status in ACTIVE_RUN_STATUSES), None)
    if (
        current_active_run is None
        or current_active_run.playlist_order is None
        or current_active_run.run_id != body.expected_active_run_id
    ):
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail="The playlist has advanced since it was last fetched. Refresh and try again.",
        )

    deleted_run_ids = await delete_upcoming_playlist_runs(
        db.session, run.playlist_execution_id, current_active_run.playlist_order
    )
    inserted_runs = await insert_playlist_tail_runs(
        db.session,
        current_active_run.run_group_id,
        run.playlist_execution_id,
        body.test_procedure_ids,
        current_active_run.is_device_cert,
        current_active_run.pod_name,
        current_active_run.playlist_order + 1,
        certificate_id=current_active_run.certificate_id,  # NOT the run group's current assignment
    )
    audit_description = (
        f"Replaced upcoming tests in playlist {run.playlist_execution_id}"
        f" (using certificate {current_active_run.certificate_id})"
    )
    if deleted_run_ids:
        audit_log(db.session, user.user_id, AuditChangeType.RUN_DELETED, deleted_run_ids, audit_description)
    if inserted_runs:
        audit_log(
            db.session,
            user.user_id,
            AuditChangeType.RUN_CREATED,
            [r.run_id for r in inserted_runs],
            audit_description,
        )
    await db.session.commit()

    updated_runs = await select_playlist_runs(db.session, run.playlist_execution_id)
    playlist_run_infos = [
        PlaylistRunInfo(
            run_id=r.run_id,
            test_procedure_id=r.testprocedure_id,
            status=map_run_status_to_run_status_response(r.run_status),
        )
        for r in updated_runs
    ]
    return UpdatePlaylistResponse(playlist_runs=playlist_run_infos)


@router.get(uri.RunArtifact, status_code=HTTPStatus.OK)
async def get_run_artifact(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> Response:
    """Downloads a raw binary stream of the run artifacts"""

    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    settings = get_current_settings()

    zip_data = await fetch_run_artifact_zip(db.session, settings, run)
    if zip_data is None:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Zip data does not exist.")

    return generate_run_zip_response_for_user(user, run, run_group, zip_data)


@router.get(uri.RunPowerLimitChart, status_code=HTTPStatus.OK)
async def get_run_power_limit_chart(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
    video_start_seconds: float | None = Query(None),
) -> Response:
    """Generates and returns a standalone HTML power limit chart for the run's envoy DB artifact."""
    _, _, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    deploy_release = await select_deploy_release_at(db.session, run.created_at)
    settings = get_current_settings()
    try:
        html = await generate_power_limit_chart(
            settings,
            run.run_id,
            video_start_seconds=video_start_seconds,
            deploy_release_tag=deploy_release.release_tag if deploy_release else None,
        )
    except ValueError as err:
        logger.warning(f"power_limit_chart: generation failed for {run_id=}: {err}")
        raise HTTPException(status_code=HTTPStatus.CONFLICT, detail=f"Chart generation failed: {err}") from err

    if html is None:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail="Chart unavailable: insufficient DER data in artifact.",
        )

    return Response(content=html, media_type="text/html")


@router.post(uri.RunArtifactMultiple, status_code=HTTPStatus.OK)
async def get_run_artifacts_multiple(
    request: RunArtifactMultipleRequest,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> Response:
    """Downloads multiple run artifacts as a single zip file.

    Each run's artifact (itself a zip) is extracted and placed into a folder named by run_id."""

    user = await select_user_or_raise(db.session, user_context)
    settings = get_current_settings()
    runs = await select_runs_for_user(db.session, user.user_id, request.run_ids)

    if not runs:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="No runs found for the provided run_ids.")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as outer_zf:
        for run in runs:
            run_zip_bytes = await fetch_run_artifact_zip(db.session, settings, run)
            if run_zip_bytes is None:
                continue
            folder = f"run_{run.run_id}"
            try:
                inner_zip = zipfile.ZipFile(io.BytesIO(run_zip_bytes))
                for entry in inner_zip.namelist():
                    outer_zf.writestr(f"{folder}/{entry}", inner_zip.read(entry))
            except zipfile.BadZipFile:
                # If the artifact isn't a valid zip, store it as a raw file
                outer_zf.writestr(f"{folder}/artifact.bin", run_zip_bytes)

    return Response(
        status_code=HTTPStatus.OK,
        content=buf.getvalue(),
        media_type="application/zip",
    )


@router.get(uri.RunStatus, status_code=HTTPStatus.OK)
async def get_run_status(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> RunnerStatus:
    """Can only fetch the status of a currently operating run.

    returns HTTP 200 on success with"""

    # get the run - make sure it's still "running"
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE,
            detail=f"Run {run_id} has terminated. Please download the final artifacts for status information.",
        )

    # Connect to the pod and talk to the runner's "status" endpoint. Forward the result along
    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            return await RunnerClient.status(s)
        except Exception as err:
            logger.error(
                f"Error fetching runner status for run {run.run_id} @ {pod_routes.internal_base_url}.",
            )
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to connect to run {run.run_id}'s pod to fetch status.",
            ) from err


@router.get(uri.RunTestProcedure, status_code=HTTPStatus.OK)
async def get_run_test_procedure(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> RunTestProcedureResponse:
    """Fetches the test procedure (id + YAML definition) that the runner is executing for a currently operating run.
    For sandbox runs, this will be the user supplied sandbox YAML.

    returns HTTP 200 on success, HTTP 410 if the run has terminated or HTTP 409 if the run isn't the test currently
    loaded by the runner (eg - an upcoming playlist run)"""

    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE,
            detail=f"Run {run_id} has terminated. The test procedure is only available for active runs.",
        )

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            test_definition = await RunnerClient.test_definition(s)
        except Exception as err:
            logger.error(f"Error fetching test definition for run {run.run_id} @ {pod_routes.internal_base_url}.")
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to connect to run {run.run_id}'s pod to fetch the test procedure.",
            ) from err

    # Playlists share a pod - the runner only knows about the test it's currently executing
    if test_definition.test_procedure_id != run.testprocedure_id:
        raise HTTPException(
            status_code=HTTPStatus.CONFLICT,
            detail=f"Run {run_id} ({run.testprocedure_id}) is not the test procedure currently loaded by the runner.",
        )

    return RunTestProcedureResponse(
        test_procedure_id=test_definition.test_procedure_id, yaml_definition=test_definition.yaml_definition
    )


@router.get(uri.RunRequestList, status_code=HTTPStatus.OK)
async def get_run_request_list(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> RequestList:
    """Fetches the set of client requests that the underlying runner has collected.

    returns HTTP 200 on success with a RequestList model"""

    # get the run - make sure it's still "running"
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE,
            detail=f"Run {run_id} has terminated. Please download the final artifacts for status information.",
        )

    # Connect to the pod and talk to the runner's "status" endpoint. Forward the result along
    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            return await RunnerClient.list_requests(s)
        except Exception as err:
            logger.error(
                f"Error fetching runner request list for run {run.run_id} @ {pod_routes.internal_base_url}.",
            )
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to connect to run {run.run_id}'s pod to fetch request list.",
            ) from err


@router.get(uri.RunRequest, status_code=HTTPStatus.OK)
async def get_run_request_data(
    run_id: int,
    request_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> RequestData:
    """Fetches a specific client request that the underlying runner has collected. request_id can be discovered via
    get_run_request_list endpoint or from a RunnerStatus response.

    returns HTTP 200 on success with a RequestData model"""

    # get the run - make sure it's still "running"
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE,
            detail=f"Run {run_id} has terminated. Please download the final artifacts for status information.",
        )

    # Connect to the pod and talk to the runner's "status" endpoint. Forward the result along
    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            return await RunnerClient.get_request(s, request_id)
        except Exception as err:
            logger.error(
                f"Error fetching runner req {request_id} for run {run.run_id} @ {pod_routes.internal_base_url}.",
            )
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to connect to run {run.run_id}'s pod to fetch request {request_id}.",
            ) from err


@router.get(uri.RunProceed, status_code=HTTPStatus.OK)
async def proceed_proxy(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> ProceedResponse:
    """Forwards the proceed request to the appropriate runner instance and returns the runners response back
    to the client.
    """

    # get the run - make sure it's still "running"
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE, detail="Run {run_id} has terminated. Unable to send proceed signal."
        )

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn,
        settings.envoy_prefix,
        settings.podman_runner_port,
        pod_resources,
        run_group,
        run,
        dev_localhost_port_base=settings.dev_runner_localhost_port_base,
    )
    async with ClientSession(
        base_url=pod_routes.internal_base_url,
        timeout=ClientTimeout(settings.comms_timeout_seconds),
    ) as s:
        try:
            return await RunnerClient.proceed(s)
        except Exception as err:
            msg = f"Error sending proceed to run {run.run_id}."
            logger.error(msg)
            raise HTTPException(status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail=msg) from err


@router.get(uri.RunList, status_code=HTTPStatus.OK)
async def get_run_list(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
    passed: bool | None = Query(default=None),
) -> list[RunResponse]:
    """Returns all the successful runs for a user across all run groups (if passed=True)

    This endpoint will not simply return all runs for a user across all run groups.
    This is not functionality we need or should expose at this time.

    The query parameter 'passed' must be supplied and must be True otherwise a BAD REQUEST response is returned.
    """

    if not passed:
        msg = (
            f"Only retrieving passed runs is supported. Please set 'passed' query parameter: {uri.RunList}?passed=true."
        )
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail=msg)

    user = await select_user_or_raise(db.session, user_context)
    runs = await select_passed_runs_for_user(db.session, user_id=user.user_id)

    settings = get_current_settings()

    run_responses: list[RunResponse] = []
    for run in runs:
        pod_resources = PodResources.from_run(settings.podman_network, run)
        pod_routes = PodRoutes.from_run(
            settings.cactus_fqdn,
            settings.envoy_prefix,
            settings.podman_runner_port,
            pod_resources,
            run.run_group,
            run,
            dev_localhost_port_base=settings.dev_runner_localhost_port_base,
        )
        run_responses.append(map_run_to_run_response(settings, run, pod_routes))

    return run_responses
