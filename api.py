from fastapi import FastAPI, HTTPException, Query

from data.database import (
    initialize_database,
    get_all_incidents,
    get_incident_by_id,
    get_open_incidents,
    get_resolved_incidents,
    get_recent_incidents,
    get_incidents_by_hostname,
    get_incident_events,
    get_incident_with_events,
    get_latest_incident_analysis
)

from services.incident_analyzer import analyze_incident


app = FastAPI(
    title="OpsWatch API",
    description="REST API for the OpsWatch monitoring system.",
    version="0.1.0"
)


# Make sure the database exists when the API starts.
initialize_database()


@app.get("/")
def root():
    """Basic API information."""

    return {
        "service": "OpsWatch API",
        "version": "0.1.0",
        "status": "running"
    }


@app.get("/health")
def health():
    """Simple API health check."""

    return {
        "status": "healthy"
    }


@app.get("/incidents")
def read_all_incidents():
    """Return all recorded incidents."""

    return get_all_incidents()


@app.get("/incidents/open")
def read_open_incidents():
    """Return all currently open incidents."""

    return get_open_incidents()


@app.get("/incidents/resolved")
def read_resolved_incidents():
    """Return all resolved incidents."""

    return get_resolved_incidents()


@app.get("/incidents/recent")
def read_recent_incidents(
    limit: int = Query(
        default=5,
        ge=1,
        le=100
    )
):
    """Return the most recently opened incidents."""

    return get_recent_incidents(limit)


@app.get("/incidents/host/{hostname}")
def read_incidents_by_hostname(hostname: str):
    """Return all incidents belonging to a host."""

    return get_incidents_by_hostname(hostname)


@app.get("/incidents/{incident_id}/events")
def read_incident_events(incident_id: str):
    """Return the event timeline for an incident."""

    incident = get_incident_by_id(incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return get_incident_events(incident_id)


@app.get("/incidents/{incident_id}/analysis")
def read_incident_analysis(incident_id: str):
    """Return the latest saved Claude analysis for an incident."""

    incident = get_incident_by_id(
        incident_id
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    analysis = get_latest_incident_analysis(
        incident_id
    )

    if analysis is None:
        raise HTTPException(
            status_code=404,
            detail="No saved analysis found for this incident"
        )

    return analysis


@app.post("/incidents/{incident_id}/analyze")
def create_incident_analysis(
    incident_id: str,
    force_refresh: bool = Query(
        default=False
    )
):
    """
    Analyze an incident with Claude.

    A matching saved analysis is reused unless
    force_refresh=true is supplied.
    """

    incident = get_incident_by_id(
        incident_id
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    result = analyze_incident(
        incident_id,
        force_refresh=force_refresh
    )

    if not result.get(
        "success",
        False
    ):
        raise HTTPException(
            status_code=503,
            detail=result.get(
                "details",
                "Incident analysis failed"
            )
        )

    return result


@app.get("/incidents/{incident_id}")
def read_incident(incident_id: str):
    """Return one incident and its event history."""

    incident = get_incident_with_events(
        incident_id
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return incident