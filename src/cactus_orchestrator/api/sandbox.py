import logging
from http import HTTPStatus
from typing import Annotated

from cactus_runner.client import ClientSession, ClientTimeout, RunnerClient, RunnerClientError
from cactus_schema.orchestrator import uri
from cactus_schema.runner import ManualAction, ManualActionSchema, ParameterSchema
from cactus_schema.runner import ParameterType as SchemaParameterType
from cactus_test_definitions.client.actions import ACTION_PARAMETER_SCHEMA
from cactus_test_definitions.parameters import ParameterSchema as DefinitionParameterSchema
from cactus_test_definitions.parameters import ParameterType as DefinitionParameterType
from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi_async_sqlalchemy import db

from cactus_orchestrator.api.common import select_user_run_group_run_or_raise
from cactus_orchestrator.auth import AuthPerm, UserContext, jwt_validator
from cactus_orchestrator.crud import ACTIVE_RUN_STATUSES
from cactus_orchestrator.pod.models import PodResources, PodRoutes
from cactus_orchestrator.settings import get_current_settings

logger = logging.getLogger(__name__)

router = APIRouter()


# Maps each cactus-test-definitions ParameterType to its (simplified) UX equivalent: (parameter_type, is_list).
# A value of None indicates a type that has no UX equivalent - actions with such a parameter are not offered
PARAMETER_TYPE_MAPPING: dict[DefinitionParameterType, tuple[SchemaParameterType, bool] | None] = {
    DefinitionParameterType.String: (SchemaParameterType.String, False),
    DefinitionParameterType.HexBinary: (SchemaParameterType.String, False),
    DefinitionParameterType.CSIPAusResource: (SchemaParameterType.String, False),
    DefinitionParameterType.CSIPAusReadingType: (SchemaParameterType.String, False),
    DefinitionParameterType.CSIPAusReadingLocation: (SchemaParameterType.String, False),
    DefinitionParameterType.CSIPAusVersion: (SchemaParameterType.String, False),
    DefinitionParameterType.ListString: (SchemaParameterType.String, True),
    DefinitionParameterType.ListCSIPAusResource: (SchemaParameterType.String, True),
    DefinitionParameterType.ListCSIPAusReadingType: (SchemaParameterType.String, True),
    DefinitionParameterType.ListCSIPAusVersion: (SchemaParameterType.String, True),
    DefinitionParameterType.Integer: (SchemaParameterType.Number, False),
    DefinitionParameterType.UnsignedInteger: (SchemaParameterType.Number, False),
    DefinitionParameterType.Float: (SchemaParameterType.Number, False),
    DefinitionParameterType.ListInteger: (SchemaParameterType.Number, True),
    DefinitionParameterType.ListFloat: (SchemaParameterType.Number, True),
    DefinitionParameterType.Boolean: (SchemaParameterType.Boolean, False),
    DefinitionParameterType.DateTime: (SchemaParameterType.DateTime, False),
    DefinitionParameterType.ReadingTypeValues: None,  # dict[CSIPAusReadingType, list[float]] - no UX equivalent
}


def map_parameter_schema(schema: DefinitionParameterSchema) -> ParameterSchema | None:
    """Maps a cactus-test-definitions ParameterSchema to the UX equivalent. None if there is no equivalent."""
    mapped = PARAMETER_TYPE_MAPPING.get(schema.expected_type, None)
    if mapped is None:
        return None
    parameter_type, is_list = mapped
    return ParameterSchema(parameter_type=parameter_type, is_mandatory=schema.mandatory, is_list=is_list)


def generate_manual_action_schemas(
    action_parameter_schema: dict[str, dict[str, DefinitionParameterSchema]],
) -> list[ManualActionSchema]:
    """Converts cactus-test-definitions ACTION_PARAMETER_SCHEMA into a list of ManualActionSchema (sorted by
    action_id). Actions with any parameter that has no UX equivalent are excluded."""
    schemas: list[ManualActionSchema] = []
    for action_id, parameters in sorted(action_parameter_schema.items()):
        mapped_parameters = {name: map_parameter_schema(p) for name, p in parameters.items()}
        unmapped = [name for name, p in mapped_parameters.items() if p is None]
        if unmapped:
            logger.warning(f"Excluding action '{action_id}' from sandbox schema. Unsupported parameter(s): {unmapped}")
            continue
        schemas.append(
            ManualActionSchema(
                action_id=action_id,
                parameter_schema={name: p for name, p in mapped_parameters.items() if p is not None},
            )
        )
    return schemas


MANUAL_ACTION_SCHEMAS: list[ManualActionSchema] = generate_manual_action_schemas(ACTION_PARAMETER_SCHEMA)


@router.get(uri.SandboxActionSchema, status_code=HTTPStatus.OK)
async def get_sandbox_action_schema(
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> list[ManualActionSchema]:
    """Lists every ManualAction (and its parameters) that can be executed against a sandbox run"""
    return MANUAL_ACTION_SCHEMAS


@router.post(uri.SandboxActionList, status_code=HTTPStatus.NO_CONTENT)
async def execute_sandbox_action(
    run_id: int,
    action: ManualAction,
    user_context: Annotated[UserContext, Depends(jwt_validator.verify_jwt_and_check_perms({AuthPerm.user_all}))],
) -> Response:
    """Forwards a single ManualAction to the runner for immediate execution. Only valid for active sandbox runs.

    returns HTTP 204 on success, HTTP 400 if the run isn't a sandbox run or the runner rejected the action as invalid,
    HTTP 409 if the runner failed to apply the action, HTTP 410 if the run has terminated."""
    _, run_group, run = await select_user_run_group_run_or_raise(db.session, user_context, run_id)
    if not run.is_sandbox:
        raise HTTPException(
            status_code=HTTPStatus.BAD_REQUEST, detail=f"Run {run_id} is not a sandbox run. Actions are unsupported."
        )
    if run.run_status not in ACTIVE_RUN_STATUSES:
        raise HTTPException(status_code=HTTPStatus.GONE, detail=f"Run {run_id} has terminated.")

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
            await RunnerClient.manual_action(s, action)
        except RunnerClientError as err:
            # The runner signals an invalid action (400) or an action that failed to apply (409) - pass these (and the
            # reason) back to the user. Anything else is a failure of the runner itself.
            if err.http_status_code in (HTTPStatus.BAD_REQUEST, HTTPStatus.CONFLICT):
                raise HTTPException(
                    status_code=err.http_status_code,
                    detail=f"Action '{action.action_id}' rejected for run {run_id}: {err.error_message}",
                ) from err
            logger.error(f"Error sending manual action to run {run_id} @ {pod_routes.internal_base_url}.")
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to send action to run {run_id}'s pod.",
            ) from err
        except Exception as err:
            logger.error(f"Error sending manual action to run {run_id} @ {pod_routes.internal_base_url}.")
            raise HTTPException(
                status_code=HTTPStatus.INTERNAL_SERVER_ERROR,
                detail=f"Unable to send action to run {run_id}'s pod.",
            ) from err

    return Response(status_code=HTTPStatus.NO_CONTENT)
