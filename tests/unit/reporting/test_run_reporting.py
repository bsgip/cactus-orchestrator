import http
import random
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest
from assertical.fake.generator import generate_class_instance
from cactus_runner.app.envoy_common import ReadingLocation
from cactus_runner.app.timeline import Timeline, TimelineDataStream
from cactus_runner.models import (
    ActiveTestProcedure,
    CheckResult,
    ReadingType,
    RunnerState,
    SiteDER,
    SiteDERAvailability,
    SiteDERRating,
    SiteDERSetting,
    SiteDERStatus,
    StepInfo,
)
from cactus_runner.models import Site as CactusRunnerSite
from cactus_schema.runner import ClientInteraction, ClientInteractionType, RequestEntry, WarningEntry
from cactus_test_definitions import CSIPAusVersion
from cactus_test_definitions.client import TestProcedureId, get_test_procedure
from envoy.server.model.site_reading import SiteReading
from envoy_schema.server.schema.sep2.der import AlarmStatusType, DERControlType, DOESupportedMode
from envoy_schema.server.schema.sep2.types import (
    DataQualifierType,
    DeviceCategory,
    FlowDirectionType,
    KindType,
    PhaseCode,
    RoleFlagsType,
    UomType,
)
from reportlab.platypus import Paragraph, Table

from cactus_orchestrator.reporting.run_reporting import (
    DOCUMENT_TITLE,
    HIGHLIGHT_COLOR,
    MAX_XSD_ERROR_ROWS,
    SANDBOX_DOCUMENT_TITLE,
    SANDBOX_HIGHLIGHT_COLOR,
    device_category_to_string,
    first_page_template,
    flow_direction_to_string,
    generate_reading_count_table,
    generate_readings_timeline,
    generate_xsd_errors_section,
    get_stylesheet,
    group_xsd_errors,
    int_flag_to_string,
    later_pages_template,
    pdf_report_as_bytes,
    reading_description,
    validate_cell,
    validate_reading_duration,
)

BASIS = datetime(2023, 5, 7, tzinfo=UTC)
DT_NOW = datetime.now(UTC)


def active_test_procedure(
    test_name: TestProcedureId = TestProcedureId.ALL_01, step_status=None, witness_testing=False, run_id=None, **kwargs
):
    definition = get_test_procedure(test_name)
    if witness_testing:
        definition.classes = ["DER-A", "DER-B"]

    return generate_class_instance(
        ActiveTestProcedure,
        name=test_name,
        definition=definition,
        step_status=step_status or {"1": StepInfo()},
        finished_zip_path=None,
        run_id=run_id,
        **kwargs,
    )


def runner_state(request_history=None, client_interactions=None, active_test=None, num_requests=3, **test_kwargs):
    if active_test is None:
        active_test = active_test_procedure(**test_kwargs)
    if request_history is None:
        request_history = [generate_class_instance(RequestEntry) for _ in range(num_requests)]

    return RunnerState(
        active_test_procedure=active_test,
        request_history=request_history,
        client_interactions=client_interactions or [],
    )


def check_results(num=3, passed=True, description=None):
    return {
        f"check{i}": generate_class_instance(CheckResult, passed=passed, description=description) for i in range(num)
    }


def readings(num=3):
    sample_df = pd.DataFrame(
        {
            "scaled_value": [Decimal(1.0)],
            "time_period_start": [DT_NOW],
        }
    )
    return {generate_class_instance(ReadingType): sample_df for _ in range(num)}


def reading_counts(num=3):
    return {generate_class_instance(ReadingType): i for i in range(num)}


def sites(num=2, with_ders=True, optional_is_none=False):
    site_list = []
    for _ in range(num):
        site_ders = []
        if with_ders:
            site_ders = [
                generate_class_instance(
                    SiteDER,
                    site_der_setting=generate_class_instance(
                        SiteDERSetting, max_w_value=6, max_w_multiplier=3, optional_is_none=optional_is_none
                    ),
                    site_der_rating=generate_class_instance(SiteDERRating, optional_is_none=optional_is_none),
                    site_der_availability=generate_class_instance(
                        SiteDERAvailability, optional_is_none=optional_is_none
                    ),
                    site_der_status=generate_class_instance(SiteDERStatus, optional_is_none=optional_is_none),
                )
            ]
        site_list.append(generate_class_instance(CactusRunnerSite, site_ders=site_ders))
    return site_list


def timeline():
    return Timeline(
        DT_NOW - timedelta(seconds=350),
        20,
        [
            TimelineDataStream(
                "/derp/1 opModExpLimW", [None, None, None, -3000, -3000, -3000, -2000, -2000, -1500, -1000], True, False
            ),
            TimelineDataStream(
                "/derp/1 opModImpLimW", [5000, 5000, 5000, None, None, 5000, 5000, None, 4500, 4000], True, False
            ),
            TimelineDataStream(
                "Site Watts", [1000, 1150, 800, 600, 500, -500, -1000, -2000, -1500, -1200], False, False
            ),
            TimelineDataStream("Device Watts", [None, None, -1000, -3000, -2250, -100, 0, 0, 500, 1000], False, False),
            TimelineDataStream(
                "Default opModImpLimW", [None, None, 1000, 1000, 1500, 1500, 0, 0, 2000, 2500], True, True
            ),
            TimelineDataStream(
                "Default opModExpLimW", [-5000, -5000, 0, 0, -1000, -1000, -1000, -2000, -2500, -3000], True, True
            ),
        ],
    )


def client_interactions():
    return [
        generate_class_instance(
            ClientInteraction, interaction_type=ClientInteractionType.TEST_PROCEDURE_INIT, timestamp=DT_NOW
        ),
        generate_class_instance(
            ClientInteraction,
            interaction_type=ClientInteractionType.TEST_PROCEDURE_START,
            timestamp=DT_NOW + timedelta(seconds=5),
        ),
    ]


def request_history_comprehensive():
    """Need lots to test request chart"""
    templates = [
        ("/dcap", http.HTTPMethod.GET, http.HTTPStatus.OK, 320, "Init"),
        ("/edev", http.HTTPMethod.GET, http.HTTPStatus.OK, 310, "Unmatched"),
        ("/tm", http.HTTPMethod.GET, http.HTTPStatus.OK, 300, "Unmatched"),
        ("/dcap", http.HTTPMethod.GET, http.HTTPStatus.OK, 280, "GET-DCAP"),
        ("/dcap", http.HTTPMethod.GET, http.HTTPStatus.OK, 278, "GET-DCAP"),
        ("/edev", http.HTTPMethod.GET, http.HTTPStatus.OK, 260, "GET-EDEV-LIST"),
        ("/edev", http.HTTPMethod.GET, http.HTTPStatus.OK, 258, "GET-EDEV-LIST"),
        ("/edev", http.HTTPMethod.GET, http.HTTPStatus.OK, 256, "GET-EDEV-LIST"),
        ("/tm", http.HTTPMethod.GET, http.HTTPStatus.OK, 240, "GET-TM"),
        ("/tm", http.HTTPMethod.GET, http.HTTPStatus.OK, 238, "GET-TM"),
        ("/edev/1/der", http.HTTPMethod.GET, http.HTTPStatus.OK, 220, "GET-DER"),
        ("/edev/1/der/derg", http.HTTPMethod.GET, http.HTTPStatus.OK, 200, "GET-DER-SETTINGS"),
        ("/edev/1/der/derg", http.HTTPMethod.GET, http.HTTPStatus.OK, 198, "GET-DER-SETTINGS"),
        ("/edev/1/der/ders", http.HTTPMethod.GET, http.HTTPStatus.OK, 180, "GET-DER-STATUS"),
        ("/edev/1/der/ders", http.HTTPMethod.GET, http.HTTPStatus.OK, 178, "GET-DER-STATUS"),
        ("/edev/1/der/ders", http.HTTPMethod.GET, http.HTTPStatus.OK, 176, "GET-DER-STATUS"),
        ("/edev/1/derp", http.HTTPMethod.PUT, http.HTTPStatus.CREATED, 160, "PUT-DERP"),
        ("/edev/1/derp/1", http.HTTPMethod.GET, http.HTTPStatus.OK, 158, "PUT-DERP"),
        ("/edev", http.HTTPMethod.GET, http.HTTPStatus.OK, 140, "Unmatched"),
        ("/tm", http.HTTPMethod.GET, http.HTTPStatus.OK, 120, "Unmatched"),
    ]

    return [
        generate_class_instance(
            RequestEntry,
            url=f"https://example.com{path}",
            path=path,
            method=method,
            status=status,
            timestamp=DT_NOW - timedelta(seconds=sec),
            step_name=step,
            body_xml_errors=[],
        )
        for path, method, status, sec, step in templates
    ]


@pytest.mark.parametrize("no_spacers", [True, False])
def test_pdf_report_as_bytes(no_spacers):
    state = runner_state()
    report = pdf_report_as_bytes(
        runner_state=state,
        check_results=check_results(),
        readings=readings(),
        reading_counts=reading_counts(),
        sites=sites(),
        timeline=timeline(),
        no_spacers=no_spacers,
    )
    # Assert - we are mainly checking that no uncaught exceptions are raised generating the pdf report
    assert len(report) > 0


@pytest.mark.parametrize("all_criteria_passed", [True, False])
def test_pdf_report_as_bytes_with_warnings(all_criteria_passed):
    """Warnings from multiple categories should each get their own grouped table under the banner."""
    state = runner_state()
    warnings = [
        generate_class_instance(WarningEntry, type="der-settings.set-max-w-varied", description="d1", message="m1"),
        generate_class_instance(WarningEntry, type="der-settings.grad-w-varied", description="d2", message="m2"),
        generate_class_instance(WarningEntry, type="polling.too-frequent./dcap", description="d3", message="m3"),
    ]
    checks = check_results()
    if not all_criteria_passed:
        checks = {**checks, "extra_fail": generate_class_instance(CheckResult, passed=False)}

    report = pdf_report_as_bytes(
        runner_state=state,
        check_results=checks,
        readings=readings(),
        reading_counts=reading_counts(),
        sites=sites(),
        timeline=timeline(),
        warnings=warnings,
    )
    # Assert - we are mainly checking that no uncaught exceptions are raised generating the pdf report
    assert len(report) > 0


def test_pdf_report_as_bytes_doesnt_raise_exception_for_large_amount_of_validation_errors():
    xml_errors = [("lorem ipsum " * 10 + "\n") * 3] * 20
    state = runner_state(
        request_history=[generate_class_instance(RequestEntry, body_xml_errors=xml_errors)], num_requests=1
    )

    pdf_report_as_bytes(
        runner_state=state, check_results=check_results(), readings={}, reading_counts={}, sites=[], timeline=None
    )
    # There should be not exceptions raised due to Flowables being too large


def xsd_request(request_id: int, path: str, body_xml_errors: list[str], method=http.HTTPMethod.PUT) -> RequestEntry:
    return generate_class_instance(
        RequestEntry, request_id=request_id, path=path, method=method, body_xml_errors=body_xml_errors
    )


NOT_EXPECTED = "Element '{urn:ieee:std:2030.5:ns}setMaxChargeRateW': This element is not expected."
NOT_INT16 = "Element '{urn:ieee:std:2030.5:ns}value': '40000' is not a valid value of the atomic type 'Int16'."


def test_group_xsd_errors():
    requests = [
        xsd_request(16, "/edev/1/der/1/derg", [f"10: {NOT_EXPECTED}"]),
        xsd_request(30, "/mup/1", [f"7: {NOT_INT16}"], method=http.HTTPMethod.POST),
        xsd_request(81, "/edev/1/der/1/derg", [f"12: {NOT_EXPECTED}", f"14: {NOT_EXPECTED}"]),
        xsd_request(82, "/dcap", [], method=http.HTTPMethod.GET),
    ]

    groups = group_xsd_errors(requests)

    # Line prefix and sep2 namespace dropped, so the different lines group together, most frequent first
    assert list(groups.keys()) == [
        "Element 'setMaxChargeRateW': This element is not expected.",
        "Element 'value': '40000' is not a valid value of the atomic type 'Int16'.",
    ]
    # A request repeating the same error is counted once
    assert [r.request_id for r in groups["Element 'setMaxChargeRateW': This element is not expected."]] == [16, 81]


def test_group_xsd_errors_no_errors():
    assert group_xsd_errors([xsd_request(1, "/dcap", [], method=http.HTTPMethod.GET)]) == {}
    assert generate_xsd_errors_section([], get_stylesheet()) == []


def test_pdf_report_with_xsd_errors():
    """Covers more distinct errors than rows, more endpoints than are listed, and markup characters in a message"""
    requests = [xsd_request(i, f"/mup/{i}", [f"3: {NOT_INT16}"], method=http.HTTPMethod.POST) for i in range(5)]
    requests += [
        xsd_request(10 + i, "/edev/1/der/1/derg", [f"{i}: Error number {i}"]) for i in range(MAX_XSD_ERROR_ROWS)
    ]
    requests.append(
        xsd_request(
            50, "/edev/1/der/1/derg", ["The provided body '<?xml version=\"1.0\" & <DER'... does NOT parse as XML"]
        )
    )
    requests.append(xsd_request(51, "/dcap", [], method=http.HTTPMethod.GET))

    elements = generate_xsd_errors_section(requests, get_stylesheet())
    assert any(isinstance(e, Paragraph) and e.text == "2 further distinct XSD errors not shown." for e in elements)

    report = pdf_report_as_bytes(
        runner_state=runner_state(request_history=requests),
        check_results={**check_results(), "all-requests-xsd-valid": CheckResult(False, "Detected xsd errors")},
        readings={},
        reading_counts={},
        sites=[],
        timeline=None,
    )
    assert len(report) > 0


@pytest.mark.parametrize(
    "device_category,expected",
    [
        (DeviceCategory(0), "Unspecified device category (0)"),
        (DeviceCategory.SMART_ENERGY_MODULE, "smart energy module"),
        (DeviceCategory.SMART_ENERGY_MODULE | DeviceCategory.WATER_HEATER, "water heater | smart energy module"),
    ],
)
def test_device_category_to_string(device_category, expected):
    assert device_category_to_string(device_category=device_category) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (DOESupportedMode(0), "0x00"),
        (DOESupportedMode(0x03), "0x03 (OP_MOD_EXPORT_LIMIT_W OP_MOD_IMPORT_LIMIT_W)"),
        (DOESupportedMode.OP_MOD_LOAD_LIMIT_W, "0x08 (OP_MOD_LOAD_LIMIT_W)"),
        (DOESupportedMode(0x11), "0x11 (OP_MOD_EXPORT_LIMIT_W 0x10)"),  # undefined bit retained
        (AlarmStatusType.DER_FAULT_PHASE_ROTATION, "0x400 (DER_FAULT_PHASE_ROTATION)"),
        (DERControlType.CHARGE_MODE | DERControlType.OP_MOD_CONNECT, "0x05 (CHARGE_MODE OP_MOD_CONNECT)"),
    ],
)
def test_int_flag_to_string(value, expected):
    assert int_flag_to_string(value) == expected


@pytest.mark.parametrize("has_set_max_w", [True, False])
def test_pdf_report_as_bytes_with_timeline(has_set_max_w):
    state = runner_state(request_history=[])
    report = pdf_report_as_bytes(
        runner_state=state,
        check_results={},
        readings={},
        reading_counts={},
        sites=sites(num=1, with_ders=has_set_max_w),
        timeline=timeline(),
    )
    assert len(report) > 0


def test_pdf_report_as_bytes_with_timeline_power_streams():
    t = Timeline(
        DT_NOW - timedelta(seconds=300),
        20,
        [
            TimelineDataStream("/derp/1 opModExpLimW", [None] * 5 + [-500] * 10, True, False),
            TimelineDataStream("Site Power", [1000] * 5 + [None] * 2 + [-800] * 8, False, False),
            TimelineDataStream("Device Power", [-2000] * 15, False, False),
        ],
    )
    report = pdf_report_as_bytes(
        runner_state=runner_state(request_history=[]),
        check_results={},
        readings={},
        reading_counts={},
        sites=sites(num=1, with_ders=False),
        timeline=t,
    )
    assert len(report) > 0


def test_pdf_report_with_witness_test():
    state = runner_state(client_interactions=client_interactions(), witness_testing=True)

    report = pdf_report_as_bytes(
        runner_state=state,
        check_results=check_results(passed=True),
        readings=readings(),
        reading_counts=reading_counts(),
        sites=sites(),
        timeline=None,
        no_spacers=False,
    )
    assert len(report) > 0


def test_pdf_report_unset_params():
    state = runner_state(request_history=[])
    report = pdf_report_as_bytes(
        runner_state=state,
        check_results={},
        readings={},
        reading_counts={},
        sites=sites(num=1, optional_is_none=True),
        timeline=None,
    )
    assert len(report) > 0


def test_pdf_report_char_overflow():
    words = """nuclear reactor burped electrons confused technician googled how turbine
     caffeine engineer duct taped solar panel batteries achieved sentience demanding snacks
     retired grid operator stress eating donuts""".split()
    long_desc = " ".join(random.choices(words, k=80))

    state = runner_state(
        request_history=[generate_class_instance(RequestEntry, body_xml_errors=[long_desc]) for _ in range(3)],
        client_interactions=client_interactions(),
        witness_testing=True,
        num_requests=3,
    )

    report = pdf_report_as_bytes(
        runner_state=state,
        check_results=check_results(passed=False, description=long_desc),
        readings=readings(),
        reading_counts=reading_counts(),
        sites=sites(),
        timeline=None,
        no_spacers=False,
    )
    assert len(report) > 0


def test_pdf_report_everything_set():
    """Comprehensive PDF report with all features enabled"""
    now = DT_NOW

    step_status = {
        "GET-DCAP": StepInfo(started_at=now - timedelta(seconds=280), completed_at=now - timedelta(seconds=275)),
        "GET-EDEV-LIST": StepInfo(started_at=now - timedelta(seconds=260), completed_at=now - timedelta(seconds=255)),
        "GET-TM": StepInfo(started_at=now - timedelta(seconds=240), completed_at=now - timedelta(seconds=235)),
        "GET-DER": StepInfo(started_at=now - timedelta(seconds=220), completed_at=now - timedelta(seconds=215)),
        "GET-DER-SETTINGS": StepInfo(
            started_at=now - timedelta(seconds=200), completed_at=now - timedelta(seconds=195)
        ),
        "GET-DER-STATUS": StepInfo(started_at=now - timedelta(seconds=180)),  # ACTIVE - no completed_at
        "PUT-DERP": StepInfo(),  # PENDING - not started
    }

    active_test = active_test_procedure(
        step_status=step_status,
        initialised_at=now - timedelta(seconds=350),
        started_at=now - timedelta(seconds=330),
        witness_testing=True,
        run_id="80085",
    )

    interactions = [
        generate_class_instance(
            ClientInteraction,
            interaction_type=ClientInteractionType.RUNNER_START,
            timestamp=now - timedelta(seconds=400),
        ),
        generate_class_instance(
            ClientInteraction,
            interaction_type=ClientInteractionType.TEST_PROCEDURE_INIT,
            timestamp=now - timedelta(seconds=350),
        ),
        generate_class_instance(
            ClientInteraction,
            interaction_type=ClientInteractionType.TEST_PROCEDURE_START,
            timestamp=now - timedelta(seconds=330),
        ),
    ]

    state = runner_state(
        active_test=active_test, request_history=request_history_comprehensive(), client_interactions=interactions
    )

    checks = {
        "check0": generate_class_instance(
            CheckResult, passed=True, description="Initial connection established successfully"
        ),
        "check1": generate_class_instance(CheckResult, passed=True, description="Device registration completed"),
        "check2": generate_class_instance(
            CheckResult, passed=False, description="Response time exceeded threshold (expected <500ms, got 750ms)"
        ),
        "check3": generate_class_instance(CheckResult, passed=True, description="DER control parameters validated"),
        "check4": generate_class_instance(CheckResult, passed=True, description=None),
    }

    sample_df = pd.DataFrame(
        {
            "scaled_value": [Decimal(1.0), Decimal(1.5), Decimal(2.0), Decimal(1.8), Decimal(1.2)],
            "time_period_start": [now - timedelta(minutes=i * 2) for i in range(5)],
        }
    )
    read = {generate_class_instance(ReadingType): sample_df for _ in range(3)}

    counts = {
        generate_class_instance(
            ReadingType,
            mrid="longmridfortest",
            uom=UomType.REAL_POWER_WATT,
            kind=KindType.POWER,
            role_flags=ReadingLocation.SITE_READING,
        ): 10,
        generate_class_instance(
            ReadingType,
            uom=UomType.FREQUENCY_HZ,
            data_qualifier=DataQualifierType.AVERAGE,
            kind=KindType.POWER,
            role_flags=ReadingLocation.DEVICE_READING,
        ): 20,
        generate_class_instance(
            ReadingType,
            uom=UomType.VOLTS_SQUARED,
            kind=KindType.CURRENCY,
            data_qualifier=DataQualifierType.AVERAGE,
            role_flags=RoleFlagsType.IS_PEV,
        ): 30,
    }

    site_ders = [
        generate_class_instance(
            SiteDER,
            site_der_setting=generate_class_instance(SiteDERSetting, max_w_value=6000, max_w_multiplier=3),
            site_der_rating=generate_class_instance(SiteDERRating),
            site_der_availability=generate_class_instance(SiteDERAvailability),
            site_der_status=generate_class_instance(SiteDERStatus),
        )
    ]

    site_list = [
        generate_class_instance(
            CactusRunnerSite,
            site_ders=site_ders,
            nmi="NMI0000001",
            timezone_id="Australia/Sydney",
            device_category=DeviceCategory.SMART_ENERGY_MODULE,
        )
    ]

    warnings = [
        generate_class_instance(
            WarningEntry,
            type="der-settings.set-max-w-varied",
            description="setMaxW changed during the test",
            message="setMaxW varied between 5000W and 4000W",
        ),
    ]

    report = pdf_report_as_bytes(
        runner_state=state,
        check_results=checks,
        readings=read,
        reading_counts=counts,
        sites=site_list,
        timeline=timeline(),
        no_spacers=False,
        warnings=warnings,
    )

    assert len(report) > 0

    # Optional: Save and open the PDF
    # import uuid
    # import tempfile
    # import os
    # import subprocess

    # with tempfile.NamedTemporaryFile(suffix=".pdf", prefix=f"report_{uuid.uuid4().hex[:8]}_", delete=False) as f:
    #     f.write(report)
    #     f.flush()
    #     print(f"Saved comprehensive PDF report: {os.path.basename(f.name)}")
    #     subprocess.run(["xdg-open", f.name])


@pytest.mark.parametrize(
    "col_idx,field_name,valid_value,enum_member",
    [
        (3, "uom", UomType.REAL_POWER_WATT.value, UomType.REAL_POWER_WATT),
        (3, "uom", UomType.REAL_ENERGY_WATT_HOURS.value, UomType.REAL_ENERGY_WATT_HOURS),
        (4, "data_qualifier", DataQualifierType.AVERAGE.value, DataQualifierType.AVERAGE),
        (4, "data_qualifier", DataQualifierType.NOT_APPLICABLE.value, DataQualifierType.NOT_APPLICABLE),
        (5, "kind", KindType.POWER.value, KindType.POWER),
        (5, "kind", KindType.ENERGY.value, KindType.ENERGY),
        (6, "phase", PhaseCode.PHASE_ABC.value, PhaseCode.PHASE_ABC),
    ],
)
def test_validate_cell_with_int_enums(col_idx, field_name, valid_value, enum_member):
    """Test that validate_cell correctly handles both integer values and enum members"""
    # Test with integer value (.value)
    defaults = {
        "role_flags": 0,
        "uom": UomType.VOLTAGE.value if field_name == "phase" else UomType.REAL_POWER_WATT.value,
        "data_qualifier": DataQualifierType.AVERAGE.value,
        "kind": KindType.POWER.value,
        "phase": PhaseCode.PHASE_ABC.value,
    }
    overrides = {field_name: valid_value}
    kwargs: dict = defaults | overrides
    reading_type_int = generate_class_instance(
        ReadingType,
        **kwargs,
    )
    # setattr(reading_type_int, field_name, valid_value)

    error = validate_cell(reading_type_int, col_idx=col_idx, row_num=1)
    assert error is None, f"Expected no error for int {field_name} value {valid_value}"

    overrides = {field_name: enum_member}
    kwargs: dict = defaults | overrides
    # Test with enum member (should also work the same)
    reading_type_enum = generate_class_instance(
        ReadingType,
        **kwargs,
    )
    # setattr(reading_type_enum, field_name, enum_member)

    error = validate_cell(reading_type_enum, col_idx=col_idx, row_num=1)
    assert error is None, f"Expected no error for enum member {field_name} value {enum_member}"


@pytest.mark.parametrize(
    "durations,allow_zero,expected_dropped,expected_invalid,expected_warning_count,expected_warning_substrings",
    [
        ([60, 300, 120], False, 0, 0, 0, []),
        ([60, 0, None], False, 2, 0, 1, ["2 readings excluded from timeline generation"]),
        ([60, 0, None], True, 0, 0, 0, []),
        ([60, 0, None], False, 2, 0, 1, ["2 readings excluded from timeline generation"]),
        ([0, None, 45, 120], False, 2, 1, 2, ["2 readings excluded", "1 reading has invalid duration"]),
        ([None], False, 1, 0, 1, ["1 reading excluded"]),
        ([60, 45, 73], False, 0, 2, 1, ["2 readings have invalid duration (not divisible by 60)"]),
        ([0, None, 45, 120], False, 2, 1, 2, ["1 reading has invalid duration", "2 readings excluded from timeline"]),
        ([45], False, 0, 1, 1, ["1 reading has invalid duration"]),
        ([0, 0, 0], False, 3, 0, 1, ["3 readings excluded"]),
        ([0, 0, 0], True, 0, 0, 0, []),
    ],
)
def test_validate_reading_duration(
    durations, allow_zero, expected_dropped, expected_invalid, expected_warning_count, expected_warning_substrings
):
    """Test validation of reading durations with various scenarios"""
    readings_df = pd.DataFrame([_create_reading(i + 1, dur) for i, dur in enumerate(durations)])

    dropped_count, invalid_count, warnings = validate_reading_duration(readings_df, allow_zero)

    assert dropped_count == expected_dropped
    assert invalid_count == expected_invalid
    assert len(warnings) == expected_warning_count
    for substring in expected_warning_substrings:
        assert any(substring in w for w in warnings), f"Expected '{substring}' in warnings: {warnings}"


@pytest.mark.parametrize("allow_zero_duration", [True, False])
def test_validate_reading_duration_empty_dataframe(allow_zero_duration: bool):
    """Test that empty dataframe returns no issues"""
    readings_df = pd.DataFrame()

    dropped_count, invalid_count, warnings = validate_reading_duration(readings_df, allow_zero_duration)

    assert dropped_count == 0
    assert invalid_count == 0
    assert warnings == []


def _create_reading(seed: int, time_period_seconds: int | None) -> dict:
    """Helper to create a SiteReading dict for testing"""
    return generate_class_instance(
        SiteReading,
        seed=seed,
        site_reading_type_id=1,
        value=seed * 100,
        time_period_start=BASIS + timedelta(seconds=seed * 60),
        time_period_seconds=time_period_seconds,
    ).__dict__


@pytest.mark.parametrize(
    "is_sandbox_run, expected_title, expected_color",
    [
        (True, SANDBOX_DOCUMENT_TITLE, SANDBOX_HIGHLIGHT_COLOR),
        (False, DOCUMENT_TITLE, HIGHLIGHT_COLOR),
    ],
)
def test_page_templates_sandbox_aware(is_sandbox_run: bool, expected_title: str, expected_color):
    unexpected_color = HIGHLIGHT_COLOR if is_sandbox_run else SANDBOX_HIGHLIGHT_COLOR

    # First page - banner + footer + title
    canvas = MagicMock()
    first_page_template(
        canvas,
        MagicMock(page=1),
        test_procedure_name="ALL-01",
        test_run_id="123",
        csip_aus_version=CSIPAusVersion.RELEASE_1_2,
        deploy_release_tag=None,
        is_sandbox_run=is_sandbox_run,
    )
    fill_colors = [c.args[0] for c in canvas.setFillColor.call_args_list]
    assert fill_colors.count(expected_color) == 2  # banner + footer
    assert unexpected_color not in fill_colors
    assert expected_title in [c.args[2] for c in canvas.drawString.call_args_list]

    # Later pages - footer only
    canvas = MagicMock()
    later_pages_template(
        canvas, MagicMock(page=2), test_procedure_name="ALL-01", test_run_id="123", is_sandbox_run=is_sandbox_run
    )
    fill_colors = [c.args[0] for c in canvas.setFillColor.call_args_list]
    assert fill_colors.count(expected_color) == 1
    assert unexpected_color not in fill_colors


def test_sandbox_banner_color_differs():
    assert SANDBOX_HIGHLIGHT_COLOR != HIGHLIGHT_COLOR
    assert SANDBOX_DOCUMENT_TITLE != DOCUMENT_TITLE


@pytest.mark.parametrize(
    "flow_direction, expected",
    [
        (FlowDirectionType.FORWARD, "forward"),
        (FlowDirectionType.REVERSE, "reverse"),
        (FlowDirectionType.NOT_APPLICABLE, "n/a"),
        (1, "forward"),
        (19, "reverse"),
        (0, "n/a"),
        (5, "5"),  # Reserved value
    ],
)
def test_flow_direction_to_string(flow_direction, expected):
    assert flow_direction_to_string(flow_direction) == expected


@pytest.mark.parametrize(
    "phase, flow_direction, expected",
    [
        (
            PhaseCode.PHASE_CA,
            FlowDirectionType.FORWARD,
            "/mup/4: real power watt (average, phase ca, flowDirection forward)",
        ),
        (
            PhaseCode.NOT_APPLICABLE,
            FlowDirectionType.REVERSE,
            "/mup/4: real power watt (average, flowDirection reverse)",
        ),
        (
            PhaseCode.NOT_APPLICABLE,
            FlowDirectionType.NOT_APPLICABLE,
            "/mup/4: real power watt (average, flowDirection n/a)",
        ),
    ],
)
def test_reading_description_includes_flow_direction(phase, flow_direction, expected):
    """The /mup charts plot raw reading values - the flowDirection is stated so their sign can be interpreted"""
    srt = generate_class_instance(
        ReadingType,
        site_reading_type_id=4,
        uom=UomType.REAL_POWER_WATT,
        data_qualifier=DataQualifierType.AVERAGE,
        phase=phase,
        flow_direction=flow_direction,
    )
    assert reading_description(srt) == expected


@pytest.mark.parametrize("uom, expect_error_row", [(UomType.REAL_POWER_WATT, False), (UomType.APPARENT_POWER_VA, True)])
def test_generate_reading_count_table_flow_direction_column(uom: UomType, expect_error_row: bool):
    """The readings table states each reading type's flowDirection - including when an error row follows it"""
    srt = generate_class_instance(
        ReadingType,
        site_reading_type_id=4,
        role_flags=RoleFlagsType.IS_MIRROR | RoleFlagsType.IS_DER | RoleFlagsType.IS_SUBMETER,
        uom=uom,
        data_qualifier=DataQualifierType.AVERAGE,
        kind=KindType.POWER,
        phase=PhaseCode.PHASE_CA,
        flow_direction=FlowDirectionType.REVERSE,
    )

    elements = generate_reading_count_table({srt: 9}, get_stylesheet())
    table = next(e for e in elements if isinstance(e, Table))
    cells: list[list] = table._cellvalues  # ty: ignore[missing-attribute]
    header, row = cells[0], cells[1]
    assert all(len(r) == len(header) for r in cells)
    assert row[header.index("Flow Dir.")] == "reverse"
    assert row[header.index("# Readings")] == 9
    if expect_error_row:
        assert "UOM" in cells[2][0]
    else:
        assert len(cells) == 2


def test_generate_readings_timeline_relative_x_axis_is_seconds():
    """Time relative to test start is charted in seconds (not the nanoseconds plotly would chart from a timedelta)"""
    readings_df = pd.DataFrame(
        {
            "time_period_start": [
                BASIS - timedelta(seconds=15),
                BASIS + timedelta(seconds=45),
                BASIS + timedelta(seconds=105),
            ],
            "scaled_value": [-16063, -10814, -5477],
        }
    )

    with patch("cactus_orchestrator.reporting.run_reporting.fig_to_image") as mock_fig_to_image:
        generate_readings_timeline(readings_df=readings_df, quantity="real power watt", base_timestamp=BASIS)

    fig = mock_fig_to_image.call_args.kwargs["fig"]
    assert list(fig.data[0].x) == [-15.0, 45.0, 105.0]
    assert list(fig.data[0].y) == [-16063, -10814, -5477]
    assert fig.layout.xaxis.title.text == "Time relative to test start (s)"
