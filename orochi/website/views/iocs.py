import json
import logging
import sys
from urllib.parse import urlencode

import requests
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden, JsonResponse
from django.http.response import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_http_methods

from orochi.website.defaults import (
    SERVICE_ABUSEIPDB,
    SERVICE_GREYNOISE,
    SERVICE_MISP,
    SERVICE_NETAPI,
    SERVICE_OTX,
    SERVICE_VIRUSTOTAL,
)
from orochi.website.ioc import (
    export_iocs_to_stix,
)
from orochi.website.models import (
    Dump,
    DumpIOC,
    Service,
)
from orochi.website.tlp import TLPExportBlocked, tlp_label
from orochi.website.views.common import (
    forbidden_response,
    is_not_readonly,
    user_can_see_dump,
)

logger = logging.getLogger(__name__)


def _views_pkg():
    """The ``orochi.website.views`` package, so tests can patch helpers exposed there."""
    return sys.modules["orochi.website.views"]


@login_required
@require_http_methods(["GET", "POST"])
def dump_iocs(request, index):
    """View and extract IOCs for a memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot run IOC extraction.")
        _views_pkg().extract_dump_iocs(dump)
    else:
        # Auto-extract on first visit if none exist
        if not dump.iocs.exists():
            _views_pkg().extract_dump_iocs(dump)

    iocs = list(dump.iocs.select_related("indicator").all())
    from orochi.website.ioc import compute_ioc_cross_correlations

    correlations = compute_ioc_cross_correlations(request.user, iocs)
    for ioc in iocs:
        corr = correlations.get(ioc.pk, {})
        ioc.corr_dumps = corr.get("dump_count", 1)
        ioc.corr_cases = corr.get("case_count", 0)

    kpi_counts = {
        "total": len(iocs),
        "malicious": sum(1 for i in iocs if i.is_malicious),
        "ip": sum(1 for i in iocs if i.ioc_type == "ip"),
        "hash": sum(1 for i in iocs if i.ioc_type in ("hash_sha256", "hash_md5")),
        "domain": sum(1 for i in iocs if i.ioc_type == "domain"),
        "url": sum(1 for i in iocs if i.ioc_type == "url"),
        "yara": sum(1 for i in iocs if i.ioc_type == "yara"),
    }

    # Available services status
    services = {s.name: s for s in Service.objects.all()}
    intel_services = {
        "misp": SERVICE_MISP in services,
        "virustotal": SERVICE_VIRUSTOTAL in services,
        "abuseipdb": SERVICE_ABUSEIPDB in services,
        "otx": SERVICE_OTX in services,
        "greynoise": SERVICE_GREYNOISE in services,
        "netapi": SERVICE_NETAPI in services,
    }

    is_htmx = getattr(request, "htmx", False)
    template = "website/partial_dump_iocs.html" if is_htmx else "website/dump_iocs.html"
    return render(
        request,
        template,
        {
            "dump": dump,
            "iocs": iocs,
            "kpi_counts": kpi_counts,
            "intel_services": intel_services,
            "readonly": not is_not_readonly(request.user),
            "is_standalone": not is_htmx,
        },
    )


@login_required
@require_http_methods(["POST"])
def ioc_enrich(request, index, ioc_id):
    """Enrich a single IOC using configured threat intel services."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    if not is_not_readonly(request.user):
        return HttpResponseForbidden("Read-only users cannot run threat enrichment.")

    ioc = get_object_or_404(DumpIOC, id=ioc_id, dump=dump)
    results = _views_pkg().enrich_ioc(ioc)
    return JsonResponse(
        {
            "success": True,
            "ioc_id": ioc.id,
            "threat_score": ioc.threat_score,
            "is_malicious": ioc.is_malicious,
            "enrichment": ioc.enrichment,
            "results": results,
        }
    )


@login_required
@require_http_methods(["POST"])
def ioc_enrich_all(request, index):
    """Batch enrich all IOCs for a memory dump."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    if not is_not_readonly(request.user):
        return HttpResponseForbidden("Read-only users cannot run threat enrichment.")

    from orochi.website.ioc import enrich_iocs

    return JsonResponse(enrich_iocs(dump.iocs.all(), enrich=_views_pkg().enrich_ioc))


@login_required
@require_http_methods(["POST"])
def ioc_export_misp(request, index):
    """Export IOCs for a dump to MISP."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")
    if not is_not_readonly(request.user):
        return HttpResponseForbidden("Read-only users cannot export to MISP.")

    raw_ids = request.POST.get("ioc_ids")
    if raw_ids:
        try:
            ids = [int(x.strip()) for x in raw_ids.split(",") if x.strip()]
            iocs = list(dump.iocs.filter(id__in=ids))
        except ValueError:
            iocs = list(dump.iocs.all())
    else:
        # Default: export all malicious or all IOCs if none explicitly marked malicious
        mal_iocs = list(dump.iocs.filter(is_malicious=True))
        iocs = mal_iocs if mal_iocs else list(dump.iocs.all())

    if not iocs:
        return JsonResponse(
            {"detail": "No IOCs available to export.", "message": "No IOCs available to export."}, status=400
        )

    from orochi.website.integrity import DumpIntegrityError

    try:
        res = _views_pkg().export_iocs_to_misp(dump, iocs, request.user)
        return JsonResponse(res)
    except TLPExportBlocked:
        msg = f"{tlp_label(dump.tlp)} data cannot be sent to MISP."
        return JsonResponse({"detail": msg, "message": msg}, status=403)
    except DumpIntegrityError as exc:
        return JsonResponse({"detail": exc.public_message, "message": exc.public_message}, status=409)
    except Exception:
        logger.exception("MISP IOC export failed")
        msg = "MISP IOC export failed, check the server logs for details."
        return JsonResponse({"detail": msg, "message": msg}, status=400)


@login_required
@require_http_methods(["GET"])
def ioc_export_file(request, index):
    """Download IOCs in CSV, JSON, or STIX 2.1 format."""
    dump = get_object_or_404(Dump, index=index)
    if not user_can_see_dump(request.user, dump):
        return forbidden_response(request, "Unauthorized to view this dump.")

    fmt = request.GET.get("format", "json").lower()
    from orochi.website.integrity import DumpIntegrityError, verify_dump_for_use

    if fmt != "stix":
        try:
            verify_dump_for_use(dump, user=request.user)
        except DumpIntegrityError as exc:
            return HttpResponse(exc.public_message, status=409, content_type="text/plain")

    iocs = list(dump.iocs.all())

    if fmt == "csv":
        import csv
        import io

        from orochi.website.result_export import neutralize_formula

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            ["IOC Type", "Indicator Value", "Threat Score", "Malicious", "Source Plugin", "Context", "Enrichment"]
        )
        for ioc in iocs:
            # IOC values, plugin names and context come from the memory image: neutralize spreadsheet formulas
            writer.writerow(
                [
                    neutralize_formula(str(ioc.ioc_type)),
                    neutralize_formula(str(ioc.value)),
                    ioc.threat_score,
                    ioc.is_malicious,
                    neutralize_formula(str(ioc.source_plugin or "")),
                    neutralize_formula(json.dumps(ioc.context)),
                    neutralize_formula(json.dumps(ioc.enrichment)),
                ]
            )
        response = HttpResponse(output.getvalue(), content_type="text/csv")
        response["Content-Disposition"] = f'attachment; filename="iocs_{dump.index}.csv"'
        return response

    elif fmt == "stix":
        try:
            stix_bundle = export_iocs_to_stix(dump, iocs, user=request.user)
        except DumpIntegrityError as exc:
            return HttpResponse(exc.public_message, status=409, content_type="text/plain")
        response = HttpResponse(json.dumps(stix_bundle, indent=2), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="stix2_iocs_{dump.index}.json"'
        return response

    else:  # JSON
        data = [
            {
                "id": ioc.id,
                "type": ioc.ioc_type,
                "value": ioc.value,
                "threat_score": ioc.threat_score,
                "is_malicious": ioc.is_malicious,
                "source_plugin": ioc.source_plugin,
                "context": ioc.context,
                "enrichment": ioc.enrichment,
                "created_at": ioc.created_at.isoformat(),
            }
            for ioc in iocs
        ]
        response = HttpResponse(json.dumps(data, indent=2), content_type="application/json")
        response["Content-Disposition"] = f'attachment; filename="iocs_{dump.index}.json"'
        return response


# names accepted by the connection test besides the numeric service id
_SERVICE_NAMES = {
    "misp": SERVICE_MISP,
    "virustotal": SERVICE_VIRUSTOTAL,
    "abuseipdb": SERVICE_ABUSEIPDB,
    "otx": SERVICE_OTX,
    "greynoise": SERVICE_GREYNOISE,
    "netapi": SERVICE_NETAPI,
}


def _test_misp(service, proxy_dict):
    misp = _views_pkg().PyMISP(service.url, service.decrypted_key, service.verify_ssl, proxies=proxy_dict)
    version = misp.misp_instance_version
    ver_str = version.get("version", "unknown") if isinstance(version, dict) else str(version)
    return JsonResponse({"success": True, "message": f"Connected to MISP v{ver_str}", "version": version})


def _test_abuseipdb(service, proxy_dict):
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": service.decrypted_key, "Accept": "application/json"},
        params={"ipAddress": "8.8.8.8", "maxAgeInDays": "30"},
        proxies=proxy_dict,
        timeout=8,
    )
    if resp.status_code == 200:
        return JsonResponse({"success": True, "message": "Connected to AbuseIPDB API successfully."})
    return JsonResponse(
        {"success": False, "detail": f"AbuseIPDB returned status {resp.status_code}: {resp.text}"}, status=400
    )


def _test_otx(service, proxy_dict):
    resp = requests.get(
        "https://otx.alienvault.com/api/v1/user/me",
        headers={"X-OTX-API-KEY": service.decrypted_key, "Accept": "application/json"},
        proxies=proxy_dict,
        timeout=8,
    )
    if resp.status_code == 200:
        username = resp.json().get("username", "")
        return JsonResponse({"success": True, "message": f"Connected to AlienVault OTX as user '{username}'."})
    return JsonResponse({"success": False, "detail": f"AlienVault OTX returned status {resp.status_code}"}, status=400)


def _test_greynoise(service, proxy_dict):
    resp = requests.get(
        "https://api.greynoise.io/v3/community/8.8.8.8",
        headers={"key": service.decrypted_key, "Accept": "application/json"},
        proxies=proxy_dict,
        timeout=8,
    )
    if resp.status_code in [200, 404]:
        return JsonResponse({"success": True, "message": "Connected to GreyNoise API successfully."})
    return JsonResponse({"success": False, "detail": f"GreyNoise returned status {resp.status_code}"}, status=400)


def _test_virustotal(service, proxy_dict):
    resp = requests.get(
        "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
        headers={"x-apikey": service.decrypted_key, "Accept": "application/json"},
        proxies=proxy_dict,
        timeout=8,
    )
    if resp.status_code == 200:
        return JsonResponse({"success": True, "message": "Connected to VirusTotal API v3 successfully."})
    return JsonResponse({"success": False, "detail": f"VirusTotal returned status {resp.status_code}"}, status=400)


def _test_netapi(service, proxy_dict):
    # same endpoint, limits, cooldown, redirect / TLS rules and answer checks as the enrichment
    from orochi.website.ioc import netapi_test_connection

    ok, message = netapi_test_connection(service, proxy_dict)
    if ok:
        return JsonResponse({"success": True, "message": message})
    return JsonResponse({"success": False, "detail": message}, status=400)


_SERVICE_TESTS = {
    SERVICE_MISP: _test_misp,
    SERVICE_ABUSEIPDB: _test_abuseipdb,
    SERVICE_OTX: _test_otx,
    SERVICE_GREYNOISE: _test_greynoise,
    SERVICE_VIRUSTOTAL: _test_virustotal,
    SERVICE_NETAPI: _test_netapi,
}


@login_required
@require_http_methods(["GET", "POST"])
def test_service_connection(request):
    """Test connectivity and authentication for external services (MISP, VT, AbuseIPDB, etc.)."""

    if not request.user.is_superuser:
        return HttpResponseForbidden("Only administrators can test service connectivity.")

    service_name = request.GET.get("service") or request.POST.get("service")
    try:
        service_id = int(service_name) if service_name and service_name.isdigit() else None
    except ValueError:
        service_id = None
    if not service_id:
        service_id = _SERVICE_NAMES.get(str(service_name).lower())
    if not service_id:
        return JsonResponse({"success": False, "detail": "Invalid or unspecified service."}, status=400)

    try:
        service = Service.objects.get(name=service_id)
    except Service.DoesNotExist:
        return JsonResponse({"success": False, "detail": "Service is not configured."}, status=404)

    tester = _SERVICE_TESTS.get(service.name)
    if tester is None:
        return JsonResponse({"success": False, "detail": "Service does not support connection testing."}, status=400)
    proxy_dict = service.proxy if (service.proxy and isinstance(service.proxy, dict)) else None
    try:
        return tester(service, proxy_dict)
    except Exception as exc:
        # the exception text may carry keys, internal URLs or paths: the client gets a fixed message, the log the type
        logger.warning(f"[IOC] Connection test for service {service.name} failed: {type(exc).__name__}")
        return JsonResponse(
            {"success": False, "detail": "Connection test failed with an unexpected error (see the server log)."},
            status=500,
        )


@login_required
@require_http_methods(["GET", "POST"])
def ioc_pivot_view(request, ioc_type):
    """Cross-dump pivot of one IOC (P3): dumps, hosts and cases you can see, with the row context."""
    from orochi.website.ioc import ioc_pivot
    from orochi.website.models import DetectionRule

    if ioc_type not in dict(DumpIOC.IOC_TYPE_CHOICES):
        return HttpResponseBadRequest("Unknown IOC type.")
    value = (request.GET.get("value") or request.POST.get("value") or "").strip()
    if not value:
        return HttpResponseBadRequest("Missing IOC value.")

    if request.method == "POST":
        if not is_not_readonly(request.user):
            return HttpResponseForbidden("Read-only users cannot create watchlists.")
        if ioc_type == "yara":
            messages.error(request, "YARA matches are rule names: create a YARA watchlist from the Watchlists page.")
        else:
            watchlist, created = DetectionRule.objects.get_or_create(
                mode=DetectionRule.MODE_WATCH,
                owner=request.user,
                name=f"IOC {value}"[:150],
                defaults={
                    "engine": DetectionRule.ENGINE_TEXT,
                    "definition": value[:500],
                    "visibility": DetectionRule.VISIBILITY_PRIVATE,
                    "config": {"notify": True},
                },
            )
            if created:
                messages.success(
                    request, f"Watchlist '{watchlist.name}' created: new dumps containing it will alert you."
                )
            else:
                messages.info(request, f"You already watch this IOC ('{watchlist.name}').")
        # Rebuilt from the route and the validated type (never request.path), with the value only in the query
        safe_type = next(t for t in dict(DumpIOC.IOC_TYPE_CHOICES) if t == ioc_type)
        return redirect(f"{reverse('website:ioc_pivot', args=[safe_type])}?{urlencode({'value': value})}")

    context = ioc_pivot(request.user, ioc_type, value)
    context["readonly"] = not is_not_readonly(request.user)
    context["ioc_type_label"] = dict(DumpIOC.IOC_TYPE_CHOICES)[ioc_type]
    return render(request, "website/ioc_pivot.html", context)
