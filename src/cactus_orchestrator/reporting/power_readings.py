"""Measured site/device active power from the runner's timeline, rendered as muted background traces on power charts."""

from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from typing import Any

import plotly.graph_objects as go
from cactus_runner.app.timeline import Timeline

from cactus_orchestrator.reporting.trace_colors import POWER_STREAM_COLORS

# First cactus-deploy release shipping runners (v2.12.1 / v1.20.1) that report sign normalised power readings. Earlier
# runners report raw (unnormalised) signs, so their measured power isn't charted.
IMPORT_POSITIVE_POWER_MIN_RELEASE = 198


SITE_POWER_LABEL = "Site Power"
DEVICE_POWER_LABEL = "Device Power"

# The runner's timeline reports measured power streams as the client reported them (only a REVERSE flowDirection
# inverts the sign) - which CSIP-AUS requires to be site import positive and device generation positive. The site/device
# location has no bearing on how the runner signs a reading. These map each stream label to the sign that converts it
# for display (and the convention that sign yields, named in the legend):
# Timeline chart: site import positive, device generation positive (load negative)
TIMELINE_POWER_SIGNS: Mapping[str, int] = {SITE_POWER_LABEL: 1, DEVICE_POWER_LABEL: 1}
# Export positive chart: site export positive, device generation positive (load negative)
EXPORT_POSITIVE_POWER_SIGNS: Mapping[str, int] = {SITE_POWER_LABEL: -1, DEVICE_POWER_LABEL: 1}

_POWER_CONVENTIONS: Mapping[tuple[str, int], str] = {
    (SITE_POWER_LABEL, 1): "import +",
    (SITE_POWER_LABEL, -1): "export +",
    (DEVICE_POWER_LABEL, 1): "generation +",
    (DEVICE_POWER_LABEL, -1): "load +",
}


def power_trace_name(label: str, sign: int) -> str:
    """Legend name for a measured power stream, stating the sign convention it's displayed with"""
    convention = _POWER_CONVENTIONS.get((label, sign))
    return f"{label} (measured, {convention})" if convention else f"{label} (measured)"


def is_import_positive_power_release(deploy_release_tag: str | None) -> bool:
    """Whether runs under this deploy release tag (eg "198") report sign normalised power. Unknown releases (untracked
    or non numeric branch deploys) are treated as not reporting it."""
    return (
        deploy_release_tag is not None
        and deploy_release_tag.isdigit()
        and int(deploy_release_tag) >= IMPORT_POSITIVE_POWER_MIN_RELEASE
    )


def interval_step_xy(
    timeline: Timeline, values: list[int | None], to_x: Callable[[datetime], Any]
) -> tuple[list[Any], list[int | None]]:
    """Line points drawing each timeline value as a flat step across its whole interval, with gaps breaking the line"""
    interval = timedelta(seconds=timeline.interval_seconds)
    x: list[Any] = []
    y: list[int | None] = []
    for i, watts in enumerate(values):
        start = timeline.start + i * interval
        if watts is None:
            if y and y[-1] is not None:
                x.append(to_x(start))
                y.append(None)
            continue
        x.extend([to_x(start), to_x(start + interval)])
        y.extend([watts, watts])
    return x, y


def add_power_reading_traces(
    fig: go.Figure, timeline: Timeline | None, to_x: Callable[[datetime], Any], signs: Mapping[str, int]
) -> list[int]:
    """Adds the timeline's measured power streams as muted, non-hoverable traces. Call before adding the main traces so
    these sit beneath. Each value covers its whole interval, so it's drawn as a flat step across it.

    signs: per stream label, the multiplier applied to the (site import positive, device generation positive) timeline
           values - eg TIMELINE_POWER_SIGNS

    Returns every (signed) watt value plotted"""
    if timeline is None:
        return []

    plotted: list[int] = []
    for ds in timeline.data_streams:
        color = POWER_STREAM_COLORS.get(ds.label)
        if color is None:
            continue

        sign = signs.get(ds.label, 1)
        values = [None if w is None else sign * w for w in ds.offset_watt_values]
        plotted.extend(w for w in values if w is not None)
        x, y = interval_step_xy(timeline, values, to_x)

        fig.add_trace(
            go.Scatter(
                x=x,
                y=y,
                mode="lines",
                name=power_trace_name(ds.label, sign),
                line=dict(color=color, width=1.5),
                hoverinfo="skip",
                legendrank=1001,  # Listed after the main traces (default rank 1000) despite being added first
            )
        )

    return plotted
