from datetime import UTC, datetime

import plotly.graph_objects as go
import pytest
from cactus_runner.app.timeline import Timeline, TimelineDataStream

from cactus_orchestrator.reporting.power_readings import (
    EXPORT_POSITIVE_POWER_SIGNS,
    TIMELINE_POWER_SIGNS,
    add_power_reading_traces,
    is_import_positive_power_release,
    power_trace_name,
)

T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def _to_seconds(t: datetime) -> float:
    return (t - T0).total_seconds()


def test_add_power_reading_traces_none_timeline():
    fig = go.Figure()
    assert add_power_reading_traces(fig, None, _to_seconds, TIMELINE_POWER_SIGNS) == []
    assert len(fig.data) == 0


@pytest.mark.parametrize(
    "signs, site_sign, device_sign, expected_names",
    [
        (
            TIMELINE_POWER_SIGNS,
            1,
            1,
            ["Site Power (measured, import +)", "Device Power (measured, generation +)"],
        ),
        (
            EXPORT_POSITIVE_POWER_SIGNS,
            -1,
            1,
            ["Site Power (measured, export +)", "Device Power (measured, generation +)"],
        ),
    ],
)
def test_add_power_reading_traces(signs, site_sign, device_sign, expected_names):
    timeline = Timeline(
        T0,
        20,
        [
            TimelineDataStream("/derp/1 opModExpLimW", [-500, -500, -500, -500], True, False),
            TimelineDataStream("Site Power", [100, 200, None, 300], False, False),
            TimelineDataStream("Device Power", [None, -50, -50, None], False, False),
        ],
    )
    fig = go.Figure()

    plotted = add_power_reading_traces(fig, timeline, _to_seconds, signs)

    # Only the power streams are added - each value is a step across its interval, with gaps breaking the line. A
    # leading gap doesn't add a break.
    assert [t.name for t in fig.data] == expected_names
    site, device = fig.data
    assert list(site.x) == [0, 20, 20, 40, 40, 60, 80]
    s = site_sign
    assert list(site.y) == [s * 100, s * 100, s * 200, s * 200, None, s * 300, s * 300]
    assert list(device.x) == [20, 40, 40, 60, 60]
    d = device_sign
    assert list(device.y) == [d * -50, d * -50, d * -50, d * -50, None]
    assert all(t.hoverinfo == "skip" for t in fig.data)
    assert all(t.legendrank == 1001 for t in fig.data)
    assert plotted == [s * 100, s * 200, s * 300, d * -50, d * -50]


@pytest.mark.parametrize(
    "signs, expected",
    [
        (TIMELINE_POWER_SIGNS, [-16063, 18005]),
        (EXPORT_POSITIVE_POWER_SIGNS, [16063, 18005]),
    ],
)
def test_add_power_reading_traces_generating_device(signs, expected):
    """The runner reports device power generation positive (as the client reported it) - a PV device generating
    while the site exports must chart as positive (generation +) device power, never re-signed by location"""
    timeline = Timeline(
        T0,
        20,
        [
            TimelineDataStream("Site Power", [-16063], False, False),  # Site exporting ~16kW (import positive)
            TimelineDataStream("Device Power", [18005], False, False),  # PV generating ~18kW (generation positive)
        ],
    )
    plotted = add_power_reading_traces(go.Figure(), timeline, _to_seconds, signs)
    assert plotted == expected


def test_add_power_reading_traces_device_load_generation():
    """The runner reports device power generation positive - the timeline chart shows it unchanged"""
    timeline = Timeline(
        T0,
        20,
        [
            TimelineDataStream("Site Power", [1000, 1000], False, False),  # Site importing 1kW
            TimelineDataStream("Device Power", [-1000, 3000], False, False),  # Device loading 1kW, then generating 3kW
        ],
    )
    plotted = add_power_reading_traces(go.Figure(), timeline, _to_seconds, TIMELINE_POWER_SIGNS)
    assert plotted == [1000, 1000, -1000, 3000]


@pytest.mark.parametrize(
    "label, sign, expected",
    [
        ("Site Power", 1, "Site Power (measured, import +)"),
        ("Site Power", -1, "Site Power (measured, export +)"),
        ("Device Power", 1, "Device Power (measured, generation +)"),
        ("Device Power", -1, "Device Power (measured, load +)"),
        ("Other", 1, "Other (measured)"),
    ],
)
def test_power_trace_name(label, sign, expected):
    assert power_trace_name(label, sign) == expected


@pytest.mark.parametrize(
    "deploy_release_tag, expected",
    [(None, False), ("podman21", False), ("197", False), ("198", True), ("1000", True)],
)
def test_is_import_positive_power_release(deploy_release_tag, expected):
    assert is_import_positive_power_release(deploy_release_tag) is expected
