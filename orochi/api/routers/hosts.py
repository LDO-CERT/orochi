from django.shortcuts import get_object_or_404
from ninja import Router, Status

from orochi.api.models import ErrorsOut, HostFullSchema, HostSchema, HostTimelineSchema, SuccessResponse
from orochi.api.permissions import ninja_test_required
from orochi.api.security import dual_auth
from orochi.website.models import Host

router = Router()


@router.get("/{int:host_id}/timeline", auth=dual_auth, response={200: HostTimelineSchema, 404: ErrorsOut})
def host_timeline_endpoint(request, host_id: int):
    """Dumps of a host the caller can see, with risk and triage counts, and the diffs between them (audit B4).

    404 when the host does not exist or the caller cannot see any of its dumps.
    """
    from orochi.website.hosts import host_timeline

    host = get_object_or_404(Host, pk=host_id)
    timeline = host_timeline(request.user, host)
    if not timeline["dumps"]:
        return Status(404, {"errors": "Host not found"})
    return {
        "host": host,
        "dumps": [
            {
                "index": d.index,
                "name": d.name,
                "operating_system": d.operating_system,
                "status": d.status,
                "created_at": d.created_at,
                "risk_score": d.risk_score,
                "triage_high": d.triage_high,
                "malicious_iocs": d.malicious_iocs,
            }
            for d in timeline["dumps"]
        ],
        "diffs": [
            {
                "dump_before": d.dump_before.index,
                "dump_after": d.dump_after.index,
                "created_at": d.created_at,
                "has_changes": d.has_changes,
                "summary": d.summary,
            }
            for d in timeline["diffs"]
        ],
    }


@router.get("/", auth=dual_auth, response=list[HostFullSchema])
def list_hosts(request):
    """
    Summary:
    Hosts the caller can see: those with at least one visible dump, plus hosts with no dumps yet.

    Returns:
    - List of HostFullSchema objects (admins get every host).
    """
    from orochi.website.hosts import visible_hosts

    return visible_hosts(request.user).order_by("name")


@router.post(
    "/",
    response={201: HostFullSchema, 200: HostFullSchema, 400: ErrorsOut},
    auth=dual_auth,
    url_name="host_create",
)
@ninja_test_required("is_not_readonly")
def create_host(request, host_in: HostSchema):
    """
    Summary:
    Create a new host or return existing host with the provided name.

    Args:
    - request: The request object.
    - host_in: HostSchema object containing the name of the host.

    Returns:
    - If created, returns HTTP 201 with HostFullSchema. If existing, returns HTTP 200 with HostFullSchema.
    """
    name = host_in.name.strip() if host_in.name else ""
    if not name:
        return Status(400, {"errors": "Host name cannot be empty"})
    try:
        host, created = Host.objects.get_or_create(name=name)
        return Status(201 if created else 200, host)
    except Exception as excp:
        return Status(400, {"errors": str(excp)})


@router.delete(
    "/{str:name}",
    auth=dual_auth,
    response={200: SuccessResponse, 400: ErrorsOut, 403: ErrorsOut, 404: ErrorsOut},
)
@ninja_test_required("is_not_readonly")
def delete_host(request, name: str):
    """
    Summary:
    Delete a host by name with error handling.

    Args:
    - request: The request object.
    - name: The name of the host to delete.

    Returns:
    - HTTP 200 on success, HTTP 404 if not found, HTTP 400 on error.
    """
    name = name.strip()
    from orochi.website.hosts import user_can_delete_host, visible_hosts

    host = visible_hosts(request.user).filter(name=name).first()
    if not host:
        return Status(404, {"errors": f"Host '{name}' not found"})

    if not user_can_delete_host(request.user, host):
        return Status(403, {"errors": "Only admins or the author of all its dumps can delete this host."})
    try:
        host.delete()
        return Status(200, {"message": f"Host '{name}' deleted"})
    except Exception as excp:
        return Status(400, {"errors": str(excp)})
