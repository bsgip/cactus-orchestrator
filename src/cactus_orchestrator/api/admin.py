import asyncio
import dataclasses
import logging
from datetime import UTC, datetime
from http import HTTPStatus
from typing import Annotated

from cactus_runner.client import ClientSession, ClientTimeout, RunnerClient
from cactus_schema.orchestrator import (
    AdminComplianceRequestResponse,
    AdminStatsResponse,
    ComplianceRequestResponse,
    ComplianceRequestUpdateRequest,
    ComplianceRequestUser,
    Pagination,
    ProceedResponse,
    RunGroupResponse,
    RunResponse,
    TestProcedureRunSummaryResponse,
    UserWithRunGroupsResponse,
    uri,
)
from cactus_schema.runner import RunnerStatus
from fastapi import APIRouter, Depends, Query
from fastapi.exceptions import HTTPException
from fastapi.responses import Response
from fastapi_async_sqlalchemy import db
from sqlalchemy.exc import NoResultFound
from sqlalchemy.ext.asyncio import AsyncSession

from cactus_orchestrator.api.common import (
    map_run_to_run_response,
    map_to_compliance_request_response,
    raise_if_any_sandbox_runs,
    select_user_or_raise,
    select_user_run_group_or_raise,
    select_user_run_group_run_or_raise,
    test_procedures_by_id,
)
from cactus_orchestrator.api.pagination import PageParams, build_page
from cactus_orchestrator.api.run import generate_run_zip_response_for_user
from cactus_orchestrator.api.run_group import map_group_to_group_response
from cactus_orchestrator.artifact import fetch_run_artifact_zip
from cactus_orchestrator.audit import audit_log
from cactus_orchestrator.auth import AuthPerm, UserContext, jwt_validator
from cactus_orchestrator.chart import generate_power_limit_chart
from cactus_orchestrator.crud import (
    ACTIVE_RUN_STATUSES,
    count_compliance_requests,
    count_group_runs_for_procedure,
    count_run_groups_for_user,
    count_runs_for_group,
    finalise_compliance_request,
    safe_delete_compliance_request,
    select_admin_stats,
    select_compliance_request,
    select_compliance_request_finalisation,
    select_compliance_requests,
    select_deploy_release_at,
    select_group_runs_aggregated_by_procedure,
    select_group_runs_for_procedure,
    select_run_group_counts_for_user,
    select_run_groups_by_user,
    select_run_groups_for_user,
    select_runs_for_group,
    select_user_from_run,
    select_user_from_run_group,
    select_users,
    update_compliance_request,
)
from cactus_orchestrator.filestore import fetch_compliance_finalisation_report, save_compliance_finalisation_report
from cactus_orchestrator.model import AuditChangeType, ComplianceRequest, User
from cactus_orchestrator.pod.models import PodResources, PodRoutes
from cactus_orchestrator.reporting.compliance import determine_compliance
from cactus_orchestrator.reporting.compliance_reporting import pdf_report_as_bytes
from cactus_orchestrator.settings import get_current_settings

logger = logging.getLogger(__name__)


router = APIRouter()


async def select_user_with_run_group_or_raise(
    session: AsyncSession,
    run_group_id: int,
) -> User:

    user = await select_user_from_run_group(session=session, run_group_id=run_group_id)

    if user is None:
        logger.error(f"Cannot find user associated with run group {run_group_id}")
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail=f"Cannot find run_group {run_group_id}.")
    return user


async def select_user_with_run_or_raise(
    session: AsyncSession,
    run_id: int,
) -> User:

    user = await select_user_from_run(session=session, run_id=run_id)

    if user is None:
        logger.error(f"Cannot find user associated with run {run_id}")
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail=f"Cannot find run {run_id}.")
    return user


async def assume_user_context_from_run_group(
    session: AsyncSession, user_context: UserContext, run_group_id: int
) -> tuple[UserContext, UserContext]:
    """Assumes user context of user with run group given by run_group_id.

    User must have admin permissions to assume user context of another user.

    Args:
        session (AsyncSession): A async database session
        user_context: The user context
        run_group_id: The run group id belonging to the user who user context we will assume.

    Returns:
        A tuple of the assumed user context (with run group 'run_group_id') and the original
        user context (passed in to function).
        If the user is not an admin, the returned user contexts are the same i.e. the one passed into the function.

    Raises:
        HTTPException if no user can be found associated with the 'run_group_id'.
    """

    # user is not an admin so can't assume the user context of a different user
    if AuthPerm.admin_all not in user_context.permissions:
        return user_context, user_context

    user = await select_user_with_run_group_or_raise(
        session=session,
        run_group_id=run_group_id,
    )

    assumed_user_context = UserContext(subject_id=user.subject_id, issuer_id=user.issuer_id)
    return assumed_user_context, user_context


async def assume_user_context_from_run(
    session: AsyncSession, user_context: UserContext, run_id: int
) -> tuple[UserContext, UserContext]:
    """Assumes user context of user with run given by run_id.

    User must have admin permissions to assume user context of another user.

    Args:
        session (AsyncSession): A async database session
        user_context: The user context
        run_id: The run id belonging to the user who user context we will assume.

    Returns:
        A tuple of the assumed user context (with run 'run_id') and the original
        user context (passed in to function).
        If the user is not an admin, the returned user contexts are the same i.e. the one passed into the function.

    Raises:
        HTTPException if no user can be found associated with the 'run_id'.
    """

    # user is not an admin so can't assume the user context of a different user
    if AuthPerm.admin_all not in user_context.permissions:
        return user_context, user_context

    user = await select_user_with_run_or_raise(
        session=session,
        run_id=run_id,
    )

    assumed_user_context = UserContext(subject_id=user.subject_id, issuer_id=user.issuer_id)
    return assumed_user_context, user_context


@router.get(uri.AdminUsersList, status_code=HTTPStatus.OK)
async def admin_get_users(
    _: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> list[UserWithRunGroupsResponse]:
    run_groups_by_user = await select_run_groups_by_user(db.session)
    users = await select_users(db.session)

    settings = get_current_settings()

    resp = [
        UserWithRunGroupsResponse(
            user_id=user.user_id,
            subject_id=user.subject_id,
            name=user.user_name,
            run_groups=(
                [
                    map_group_to_group_response(
                        group=rg,
                        cactus_fqdn=settings.cactus_fqdn,
                        envoy_href=settings.envoy_prefix,
                        total_runs=0,
                    )
                    for rg in run_groups_by_user[user.user_id]
                ]
                if user.user_id in run_groups_by_user
                else []
            ),
        )
        for user in users
    ]
    return resp


@router.get(uri.AdminStats, status_code=HTTPStatus.OK)
async def admin_get_stats(
    _: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> AdminStatsResponse:
    return await select_admin_stats(db.session, test_procedures_by_id)


@router.get(uri.AdminRunGroupProceduresList, status_code=HTTPStatus.OK)
async def admin_get_procedure_run_summaries_for_group(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    run_group_id: int,
) -> list[TestProcedureRunSummaryResponse]:
    """Will not serve summaries for test procedures outside the RunGroup csip_aus_version"""
    # Check permissions
    user_context, original_user_context = await assume_user_context_from_run_group(
        session=db.session, user_context=user_context, run_group_id=run_group_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_group_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    _, run_group = await select_user_run_group_or_raise(db.session, user_context, run_group_id)

    # Enumerate our aggregated summaries from the DB and combine them with additional metadata from the YAML definitions
    results: list[TestProcedureRunSummaryResponse] = []
    for agg in await select_group_runs_aggregated_by_procedure(db.session, run_group_id):
        definition = test_procedures_by_id.get(agg.test_procedure_id, None)
        if definition and (run_group.csip_aus_version in definition.target_versions):
            results.append(
                TestProcedureRunSummaryResponse(
                    test_procedure_id=agg.test_procedure_id,
                    description=definition.description,
                    category=definition.category,
                    classes=definition.classes,
                    run_count=agg.count,
                    latest_all_criteria_met=agg.latest_all_criteria_met,
                    latest_run_status=agg.latest_run_status,
                    latest_run_id=agg.latest_run_id,
                    latest_run_timestamp=agg.latest_run_timestamp,
                    immediate_start=definition.preconditions is not None and definition.preconditions.immediate_start,
                )
            )

    return results


@router.get(uri.AdminRunGroupList, status_code=HTTPStatus.OK)
async def admin_get_groups_paginated(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    page_params: Annotated[PageParams, Depends()],
    run_group_id: int | None = Query(default=None),
) -> Pagination[RunGroupResponse]:
    """Gets all the run groups for a user which owns 'run_group_id'.

    This is the admin equivalent to 'get_groups_paginated'.
    """
    if run_group_id is None:
        raise HTTPException(status_code=HTTPStatus.BAD_REQUEST, detail="run_group_id query parameter must be supplied.")

    # get user
    user_context, original_user_context = await assume_user_context_from_run_group(
        session=db.session, user_context=user_context, run_group_id=run_group_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_group_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    user = await select_user_or_raise(db.session, user_context)
    settings = get_current_settings()

    # get runs
    total = await count_run_groups_for_user(db.session, user.user_id)
    run_groups = await select_run_groups_for_user(
        db.session, user.user_id, offset=page_params.offset, limit=page_params.limit
    )
    run_group_counts = await select_run_group_counts_for_user(db.session, [r.run_group_id for r in run_groups])

    if run_groups:
        resp = [
            map_group_to_group_response(
                group, settings.cactus_fqdn, settings.envoy_prefix, run_group_counts.get(group.run_group_id, 0)
            )
            for group in run_groups
            if group
        ]
    else:
        resp = []
    return build_page(resp, total, page_params)


@router.get(uri.AdminRunArtifact, status_code=HTTPStatus.OK)
async def admin_get_run_artifact(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> Response:

    # get user
    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    settings = get_current_settings()

    # Get the download data
    zip_bytes = await fetch_run_artifact_zip(db.session, settings, run)
    if zip_bytes is None:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Run artifact data does not exist.")
    return generate_run_zip_response_for_user(user, run, run_group, zip_bytes)


@router.get(uri.AdminRunRegenerateReport, status_code=HTTPStatus.OK)
async def admin_regenerate_report_and_get_run_artifact(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> Response:

    # get user
    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    admin = await select_user_or_raise(db.session, original_user_context)
    user, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    settings = get_current_settings()

    # Get the download data - forcing a regenerate
    zip_bytes = await fetch_run_artifact_zip(db.session, settings, run, force_regenerate=True)
    if zip_bytes is None:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Run artifact data does not exist.")

    # The report lives in the file store (not the DB) - but it's still a change worth auditing
    audit_log(
        db.session,
        admin.user_id,
        AuditChangeType.RUN_REPORT_REGENERATED,
        run.run_id,
        f"Admin forced regeneration of the report for run of {run.testprocedure_id!r} owned by user {user.user_id}",
    )
    await db.session.commit()

    return generate_run_zip_response_for_user(user, run, run_group, zip_bytes)


@router.get(uri.AdminRunPowerLimitChart, status_code=HTTPStatus.OK)
async def admin_get_run_power_limit_chart(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    video_start_seconds: float | None = Query(None),
) -> Response:
    """Generates and returns a standalone HTML power limit chart for the run's envoy DB artifact (admin access)."""
    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    _, _, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    deploy_release = await select_deploy_release_at(db.session, run.created_at)
    settings = get_current_settings()

    try:
        html = await generate_power_limit_chart(
            settings,
            run_id,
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


@router.get(uri.AdminRunGroupProcedureRunList, status_code=HTTPStatus.OK)
async def admin_get_runs_for_procedure_in_group(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    run_group_id: int,
    test_procedure_id: str,
    page_params: Annotated[PageParams, Depends()],
) -> Pagination[RunResponse]:

    # Get runs
    user_context, original_user_context = await assume_user_context_from_run_group(
        session=db.session, user_context=user_context, run_group_id=run_group_id
    )
    user, run_group = await select_user_run_group_or_raise(db.session, user_context, run_group_id)
    total = await count_group_runs_for_procedure(db.session, run_group_id, test_procedure_id)
    runs = await select_group_runs_for_procedure(
        db.session, run_group_id, test_procedure_id, offset=page_params.offset, limit=page_params.limit
    )

    settings = get_current_settings()
    run_responses: list[RunResponse] = []
    for run in runs:
        pod_resources = PodResources.from_run(settings.podman_network, run)
        pod_routes = PodRoutes.from_run(
            settings.cactus_fqdn,
            settings.envoy_prefix,
            settings.podman_runner_port,
            pod_resources,
            run_group,
            run,
        )
        run_responses.append(map_run_to_run_response(settings, run, pod_routes))

    return build_page(run_responses, total, page_params)


@router.get(uri.AdminRunGroupRunList, status_code=HTTPStatus.OK)
async def admin_get_group_runs_paginated(
    run_group_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    page_params: Annotated[PageParams, Depends()],
    finalised: bool | None = Query(default=None),
    created_after: datetime = Query(default=None),  # noqa: B008
) -> Pagination[RunResponse]:

    # get runs
    user_context, original_user_context = await assume_user_context_from_run_group(
        session=db.session, user_context=user_context, run_group_id=run_group_id
    )
    user, run_group = await select_user_run_group_or_raise(db.session, user_context, run_group_id)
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
    run_responses: list[RunResponse] = []
    for run in runs:
        pod_resources = PodResources.from_run(settings.podman_network, run)
        pod_routes = PodRoutes.from_run(
            settings.cactus_fqdn,
            settings.envoy_prefix,
            settings.podman_runner_port,
            pod_resources,
            run_group,
            run,
        )
        run_responses.append(map_run_to_run_response(settings, run, pod_routes))
    return build_page(run_responses, total, page_params)


@router.get(uri.AdminRunStatus, status_code=HTTPStatus.OK)
async def admin_get_run_status(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> RunnerStatus:
    """Can only fetch the status of a currently operating run.

    returns HTTP 200 on success with"""

    # assume user
    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )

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
        settings.cactus_fqdn, settings.envoy_prefix, settings.podman_runner_port, pod_resources, run_group, run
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


@router.get(uri.AdminRunProceed, status_code=HTTPStatus.OK)
async def admin_proceed_proxy(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> ProceedResponse:
    """Forwards the proceed request to the appropriate runner instance on behalf of the run's owner."""

    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(
            status_code=HTTPStatus.GONE, detail=f"Run {run_id} has terminated. Unable to send proceed signal."
        )

    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn, settings.envoy_prefix, settings.podman_runner_port, pod_resources, run_group, run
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


@router.get(uri.AdminRun, status_code=HTTPStatus.OK)
async def admin_get_individual_run(
    run_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> RunResponse:

    # get user
    user_context, original_user_context = await assume_user_context_from_run(
        session=db.session, user_context=user_context, run_id=run_id
    )
    if user_context == original_user_context:
        logger.error(
            f"Failed to assume new user context ({run_id=},"
            f" assumed_user_context={user_context}, {original_user_context=})"
        )
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    settings = get_current_settings()
    pod_resources = PodResources.from_run(settings.podman_network, run)
    pod_routes = PodRoutes.from_run(
        settings.cactus_fqdn, settings.envoy_prefix, settings.podman_runner_port, pod_resources, run_group, run
    )

    return map_run_to_run_response(settings, run, pod_routes)


async def map_to_admin_compliance_request_response(request: ComplianceRequest) -> AdminComplianceRequestResponse:

    def map_to_user(user: User) -> ComplianceRequestUser:
        return ComplianceRequestUser(
            user_id=user.user_id,
            subject_id=user.subject_id,
            issuer_id=user.issuer_id,
            user_name=user.user_name,
        )

    return AdminComplianceRequestResponse(
        compliance_request_id=request.compliance_request_id,
        created_at=request.created_at,
        created_by=request.created_by,
        created_by_user=map_to_user(request.created_by_user),
        updated_at=request.updated_at,
        updated_by=request.updated_by,
        updated_by_user=map_to_user(request.updated_by_user),
        status=request.status,
        classes={c.compliance_class for c in request.classes},
        runs={r.compliance_run_id for r in request.runs},
        csip_aus_version=request.csip_aus_version,
        cactus_version=request.cactus_version,
        witnessed_at=request.witnessed_at,
        der_brand=request.der_brand,
        der_oem=request.der_oem,
        der_series=request.der_series,
        der_cec_listed_models=request.der_cec_listed_models,
        der_unlisted_models=request.der_unlisted_models,
        der_white_labelled_models=request.der_white_labelled_models,
        software_client_type=request.software_client_type,
        software_client_name=request.software_client_name,
        software_client_versions=request.software_client_versions,
        onsite_hardware_details=request.onsite_hardware_details,
    )


@router.get(uri.AdminComplianceRequestList, status_code=HTTPStatus.OK)
async def admin_get_compliance_requests_paginated(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
    page_params: Annotated[PageParams, Depends()],
) -> Pagination[AdminComplianceRequestResponse]:
    total = await count_compliance_requests(session=db.session)
    requests = await select_compliance_requests(session=db.session, offset=page_params.offset, limit=page_params.limit)

    if requests:
        awaitables = [map_to_admin_compliance_request_response(r) for r in requests]
        resp = await asyncio.gather(*awaitables)
    else:
        resp = []
    return build_page(resp, total, page_params)


@router.get(uri.AdminComplianceRequest, status_code=HTTPStatus.OK)
async def admin_get_compliance_request(
    compliance_request_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> ComplianceRequestResponse | None:
    try:
        compliance_request = await select_compliance_request(
            session=db.session, compliance_request_id=compliance_request_id
        )
    except NoResultFound as err:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail=f"Compliance request {compliance_request_id} does not exist."
        ) from err

    response = await map_to_compliance_request_response(request=compliance_request)

    return response


@router.put(uri.AdminComplianceRequest, status_code=HTTPStatus.OK)
async def admin_update_compliance_request(
    compliance_request_id: int,
    body: ComplianceRequestUpdateRequest,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> ComplianceRequestResponse:
    # Get admin user
    admin = await select_user_or_raise(db.session, user_context)
    updated_by = admin.user_id

    # get compliance request
    try:
        request = await select_compliance_request(
            session=db.session,
            compliance_request_id=compliance_request_id,
        )
    except NoResultFound as exc:
        logger.debug(exc)
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND, detail=f"Compliance request {compliance_request_id} does not exist."
        ) from exc

    # Determine which parameters to update (these have a value that isn't None)
    params = {
        field.name: getattr(body, field.name)
        for field in dataclasses.fields(body)
        if getattr(body, field.name) is not None
    }
    await raise_if_any_sandbox_runs(db.session, body.runs)

    await update_compliance_request(session=db.session, updated_by=updated_by, compliance_request=request, **params)

    audit_log(
        db.session,
        admin.user_id,
        AuditChangeType.COMPLIANCE_REQUEST_UPDATED,
        compliance_request_id,
        f"Updated compliance request fields: {', '.join(sorted(params))}",
    )

    await db.session.commit()
    return await map_to_compliance_request_response(request)


@router.delete(uri.AdminComplianceRequest, status_code=HTTPStatus.OK)
async def admin_delete_compliance_request_endpoint(
    compliance_request_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> Response:
    # Get admin user
    admin = await select_user_or_raise(db.session, user_context)

    # get compliance request
    try:
        request = await select_compliance_request(
            session=db.session,
            compliance_request_id=compliance_request_id,
        )
    except NoResultFound as exc:
        logger.debug(exc)
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not Found") from exc

    try:
        request_deletable = await safe_delete_compliance_request(session=db.session, compliance_request=request)
    except Exception as exc:
        logger.error(f"Failed to delete {compliance_request_id=} for admin user {admin.user_id}", exc_info=exc)
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR, detail="Failed to delete compliance request"
        ) from exc

    if not request_deletable:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail="Compliance Request has been finalised. Unable to delete."
        )

    audit_log(
        db.session,
        admin.user_id,
        AuditChangeType.COMPLIANCE_REQUEST_DELETED,
        compliance_request_id,
        "Deleted compliance request",
    )
    await db.session.commit()
    return Response(status_code=HTTPStatus.OK)


@router.get(uri.AdminComplianceRequestArtifact, status_code=HTTPStatus.OK)
async def admin_fetch_compliance_request_artifact(
    compliance_request_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> Response:
    settings = get_current_settings()
    compliance_request_finalisation = await select_compliance_request_finalisation(
        session=db.session, compliance_request_id=compliance_request_id
    )

    if compliance_request_finalisation is None:
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not Found")

    finalisation_id = compliance_request_finalisation.compliance_request_finalisation_id
    pdf_bytes = fetch_compliance_finalisation_report(settings.file_store_path, finalisation_id)
    if pdf_bytes is None:
        logger.error(f"Could not find PDF bytes in file store for {compliance_request_id=} {finalisation_id=}")
        raise HTTPException(status_code=HTTPStatus.NOT_FOUND, detail="Not Found")

    return Response(
        status_code=HTTPStatus.OK,
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=ComplianceReport-{compliance_request_id}.pdf"},
    )


@router.post(uri.AdminComplianceRequestArtifact, status_code=HTTPStatus.OK)
async def admin_finalise_compliance_request(
    compliance_request_id: int,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.admin_all}))],
) -> Response:
    """finalise the compliance request

    - Generate compliance report
    - Update compliance request with compliance report data and set status to finalised

    Note: It is possible to finalise an already finalised compliance request without error; this allows for the
    regeneration of compliance reports.
    """

    # Fetch user requesting finalisation
    requester = await select_user_or_raise(db.session, user_context)
    requester_id = requester.user_id

    settings = get_current_settings()

    # Fetch compliance request
    try:
        compliance_request = await select_compliance_request(
            session=db.session, compliance_request_id=compliance_request_id, include_users=True
        )
    except Exception as err:
        raise HTTPException(
            status_code=HTTPStatus.NOT_FOUND,
            detail=f"Unable to find ComplianceRequest {compliance_request_id=}",
        ) from err

    # Generate compliance report
    compliance_classes, excluded_classes, class_to_test_procedures, compliance_runs = determine_compliance(
        compliance_request=compliance_request
    )

    compliance_report_file_data = pdf_report_as_bytes(
        requester=requester,
        user=compliance_request.created_by_user,
        request_id=f"{compliance_request.compliance_request_id}",
        csip_aus_version=compliance_request.csip_aus_version,
        finalisation_datetime=datetime.now(UTC),
        compliance_id=compliance_request.compliance_request_id,
        compliance_classes=compliance_classes,
        excluded_compliance_classes=excluded_classes,
        class_to_test_procedures=class_to_test_procedures,
        compliance_runs=compliance_runs,
    )

    # Update the compliance record and create finalisation record while also saving the data to the store
    try:
        finalisation_record = await finalise_compliance_request(
            db.session,
            update_by=requester_id,
            compliance_request=compliance_request,
        )

        save_compliance_finalisation_report(
            settings.file_store_path,
            finalisation_record.compliance_request_finalisation_id,
            compliance_report_file_data,
        )
    except Exception as err:
        logger.error(f"Failed to finalise {compliance_request_id=} for admin user {requester_id}", exc_info=err)
        raise HTTPException(
            status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
            detail=(f"Unable to update ComplianceRecord with compliance file data for {compliance_request_id=}"),
        ) from err

    audit_log(
        db.session,
        requester_id,
        AuditChangeType.COMPLIANCE_REQUEST_FINALISED,
        compliance_request_id,
        "Finalised compliance request with finalisation record"
        f" {finalisation_record.compliance_request_finalisation_id}",
    )
    await db.session.commit()

    return Response(
        status_code=HTTPStatus.OK,
        content=compliance_report_file_data,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=ComplianceReport-{compliance_request_id}.pdf"},
    )
