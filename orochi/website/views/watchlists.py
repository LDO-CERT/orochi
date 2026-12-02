"""Watchlists page: saved text queries and YARA rules run on every completed plugin result (audit B3)."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from orochi.website.forms import WatchlistForm
from orochi.website.models import Watchlist, WatchlistHit
from orochi.website.views.common import is_not_readonly


def _queue_retro_run(watchlist: Watchlist) -> None:
    from orochi.website.tasks import _using_dummy_task_backend, retro_run_watchlist_task

    if _using_dummy_task_backend():
        retro_run_watchlist_task.func(watchlist.pk)
    else:
        retro_run_watchlist_task.enqueue(watchlist.pk)


def _int_pk_or_404(qs, raw_id):
    if not raw_id or not str(raw_id).isdigit():
        raise Http404("No Watchlist matches the given query.")
    return get_object_or_404(qs, pk=int(raw_id))


@login_required
@require_http_methods(["GET", "POST"])
def watchlists(request):
    """List, create, edit, toggle, delete and retro-run the user's watchlists; show the hits of one of them."""
    can_edit = is_not_readonly(request.user)
    own = Watchlist.objects.filter(owner=request.user).prefetch_related("plugins").annotate(hit_count=Count("hits"))
    editing = None
    if request.GET.get("edit"):
        editing = _int_pk_or_404(own, request.GET["edit"])

    if request.method == "POST":
        if not can_edit:
            messages.error(request, "Read-only users cannot change watchlists.")
            return redirect("website:watchlists")
        action = request.POST.get("action", "save")
        if action == "save":
            instance = _int_pk_or_404(own, request.POST["id"]) if request.POST.get("id") else None
            form = WatchlistForm(request.POST, instance=instance, user=request.user)
            if form.is_valid():
                watchlist = form.save(commit=False)
                watchlist.owner = request.user
                watchlist.save()
                form.save_m2m()
                messages.success(request, f"Watchlist '{watchlist.name}' saved.")
                return redirect(f"{request.path}?watchlist={watchlist.pk}")
            editing = instance
        else:
            watchlist = _int_pk_or_404(own, request.POST.get("id"))
            if action == "toggle":
                watchlist.enabled = not watchlist.enabled
                watchlist.save(update_fields=["enabled", "updated_at"])
                messages.success(
                    request, f"Watchlist '{watchlist.name}' {'enabled' if watchlist.enabled else 'disabled'}."
                )
            elif action == "delete":
                watchlist.delete()
                messages.success(request, "Watchlist deleted.")
                return redirect("website:watchlists")
            elif action == "retro":
                _queue_retro_run(watchlist)
                messages.success(request, f"Watchlist '{watchlist.name}' is running on the existing dumps.")
            return redirect(f"{request.path}?watchlist={watchlist.pk}")
    else:
        initial = {"query": request.GET.get("query", ""), "name": request.GET.get("query", "")[:150]}
        form = WatchlistForm(instance=editing, initial=None if editing else initial, user=request.user)

    selected = None
    hits_page = None
    wl_param = request.GET.get("watchlist")
    if wl_param and str(wl_param).isdigit():
        selected = own.filter(pk=int(wl_param)).first()
    if selected:
        hits = WatchlistHit.objects.filter(watchlist=selected).select_related("dump", "result__plugin")
        hits_page = Paginator(hits, 50).get_page(request.GET.get("page"))

    return render(
        request,
        "website/watchlists.html",
        {
            "watchlists": own,
            "form": form,
            "editing": editing,
            "selected": selected,
            "hits_page": hits_page,
            "can_edit": can_edit,
        },
    )
