import io
import zipfile
from datetime import UTC, datetime
from itertools import product
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from cactus_orchestrator.artifact import (
    EnvoyDbDump,
    RawReportingData,
    fetch_run_artifact_zip,
    fetch_run_envoy_db,
    fetch_run_reporting_data_json,
)
from cactus_orchestrator.model import Run
from cactus_orchestrator.settings import get_current_settings
from tests.utils.filestore import load_file_store_for_test
from tests.utils.runner import create_runner_finalisation_zip


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_fetch_run_envoy_db_happy_path():

    # Arrange
    schema_sql = b"CREATE TABLE foo ();"
    data_sql = b"INSERT INTO foo VALUES (1);"
    run_id = 123
    load_file_store_for_test(
        run_id, create_runner_finalisation_zip(has_finalisation_data=True, envoy_db_schema=(schema_sql, data_sql))
    )
    settings = get_current_settings()

    # Act
    db_dump = fetch_run_envoy_db(settings, run_id)

    # Assert
    assert isinstance(db_dump, EnvoyDbDump)
    assert db_dump.schema_sql == schema_sql.decode()
    assert db_dump.data_sql == data_sql.decode()


def test_fetch_run_envoy_db_missing_schema():
    # Arrange
    data_sql = b"INSERT INTO foo VALUES (1);"
    run_id = 123
    load_file_store_for_test(
        run_id, create_runner_finalisation_zip(has_finalisation_data=True, envoy_db_schema=(None, data_sql))
    )
    settings = get_current_settings()

    # Act
    db_dump = fetch_run_envoy_db(settings, run_id)

    # Assert
    assert db_dump is None


def test_fetch_run_envoy_db_missing_data():
    # Arrange
    schema_sql = b"CREATE TABLE foo ();"
    run_id = 123
    load_file_store_for_test(
        run_id, create_runner_finalisation_zip(has_finalisation_data=True, envoy_db_schema=(schema_sql, None))
    )
    settings = get_current_settings()

    # Act
    db_dump = fetch_run_envoy_db(settings, run_id)

    # Assert
    assert db_dump is None


@pytest.mark.parametrize("has_finalisation_data, version", list(product([True, False], [1, 99])))
def test_fetch_run_reporting_data_json(reporting_data_json: str, has_finalisation_data: bool, version: int):
    # Arrange
    run_id = 123
    load_file_store_for_test(
        run_id,
        create_runner_finalisation_zip(
            has_finalisation_data=has_finalisation_data, reporting_data_version_json=(version, reporting_data_json)
        ),
    )
    settings = get_current_settings()

    # Act
    data = fetch_run_reporting_data_json(settings, run_id)

    # Assert
    assert isinstance(data, RawReportingData)
    assert data.raw_json == reporting_data_json
    assert data.version == version


@pytest.mark.parametrize("has_finalisation_data", [True, False])
def test_fetch_run_reporting_data_json_missing(has_finalisation_data):
    # Arrange
    run_id = 123
    load_file_store_for_test(
        run_id,
        create_runner_finalisation_zip(has_finalisation_data=has_finalisation_data, reporting_data_version_json=None),
    )
    settings = get_current_settings()

    # Act
    data = fetch_run_reporting_data_json(settings, run_id)

    # Assert
    assert data is None


@pytest.mark.parametrize("is_sandbox", [True, False])
@pytest.mark.asyncio
async def test_fetch_run_artifact_zip_passes_is_sandbox(reporting_data_json: str, is_sandbox: bool):
    """The generated PDF report should be styled according to whether the run is a sandbox run"""
    # Arrange
    run_id = 456
    load_file_store_for_test(
        run_id,
        create_runner_finalisation_zip(
            has_finalisation_data=True, reporting_data_version_json=(1, reporting_data_json)
        ),
    )
    run = Run(run_id=run_id, is_sandbox=is_sandbox, created_at=datetime(2026, 1, 1, tzinfo=UTC))

    with (
        patch("cactus_orchestrator.artifact.generate_pdf_report", new_callable=AsyncMock) as mock_generate,
        patch("cactus_orchestrator.artifact.select_playlist_position_label", new_callable=AsyncMock) as mock_label,
        patch("cactus_orchestrator.artifact.select_deploy_release_at", new_callable=AsyncMock) as mock_release,
    ):
        mock_generate.return_value = b"%PDF-fake"
        mock_label.return_value = None
        mock_release.return_value = None

        # Act
        result = await fetch_run_artifact_zip(MagicMock(), get_current_settings(), run, force_regenerate=True)

    # Assert
    assert result is not None
    mock_generate.assert_awaited_once()
    assert mock_generate.call_args.kwargs["is_sandbox_run"] is is_sandbox
