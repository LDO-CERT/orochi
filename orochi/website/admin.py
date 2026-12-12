from django import forms
from django.conf import settings
from django.contrib import admin, messages
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db.models import JSONField
from django.http import HttpResponseRedirect
from django.shortcuts import render
from django.utils.html import format_html
from django_admin_listfilter_dropdown.filters import RelatedDropdownFilter
from django_admin_multiple_choice_list_filter.list_filters import (
    MultipleChoiceListFilter,
)
from django_file_form.model_admin import FileFormAdmin
from django_file_form.models import TemporaryUploadedFile
from django_json_widget.widgets import JSONEditorWidget
from guardian.admin import GuardedModelAdminMixin
from guardian.shortcuts import assign_perm, remove_perm
from import_export import fields, resources
from import_export.admin import ExportActionMixin, ImportExportModelAdmin
from import_export.widgets import ForeignKeyWidget

from orochi.website.case_sharing import make_direct
from orochi.website.defaults import RESULT, SERVICE_NETAPI
from orochi.website.forms import (
    PluginCreateAdminForm,
    PluginEditAdminForm,
    SelectDumpExportForm,
    UserListForm,
)
from orochi.website.models import (
    Bookmark,
    Case,
    CustomRule,
    DetectionRule,
    Dump,
    DumpIOC,
    DumpNarrative,
    EventDelivery,
    Evidence,
    Folder,
    Host,
    HostDiff,
    Indicator,
    Playbook,
    PlaybookRun,
    Plugin,
    ReportTemplate,
    Result,
    Service,
    TaskLog,
    UserPlugin,
    Value,
    WatchlistHit,
)


class ResultListFilter(MultipleChoiceListFilter):
    """Admin filter on plugin result status."""

    title = "Result"
    parameter_name = "result__in"

    def lookups(self, request, model_admin):
        """Result status choices."""
        return RESULT


@admin.register(Bookmark)
class BookmarkAdmin(admin.ModelAdmin):
    """Admin for user bookmarks."""

    list_display = (
        "name",
        "get_indexes_names",
        "plugin",
        "query",
        "star",
        "user",
    )
    search_fields = ("indexes__name", "plugin__name", "user__username", "query")
    list_filter = (
        "star",
        ("plugin", RelatedDropdownFilter),
        ("user", RelatedDropdownFilter),
    )

    def get_indexes_names(self, obj):
        """Names of the bookmarked dumps."""
        return ", ".join([p.name for p in obj.indexes.all()])


class ResultResource(resources.ModelResource):
    """Import/export resource for plugin Results (dump referenced by name)."""

    dump = fields.Field(
        column_name="dump",
        attribute="dump",
        widget=ForeignKeyWidget(Dump, field="name"),
    )

    plugin = fields.Field(
        column_name="plugin",
        attribute="plugin",
        widget=ForeignKeyWidget(Plugin, field="name"),
    )

    def __init__(self, **kwargs):
        super().__init__()
        self.dump_ids = kwargs.get("dump_ids")

    def filter_export(self, queryset, **kwargs):
        """Limit the export to the dumps chosen in the export form."""
        if self.dump_ids:
            return queryset.filter(dump__pk__in=self.dump_ids)
        return queryset.all()

    class Meta:
        model = Result
        import_id_fields = ("dump", "plugin")
        exclude = ("id",)


@admin.register(Result)
class ResultAdmin(ImportExportModelAdmin):
    """Admin for plugin Results with import/export filtered by dump."""

    list_display = ("dump", "plugin", "result")
    search_fields = ("dump__name", "plugin__name")
    resource_classes = [ResultResource]
    export_form_class = SelectDumpExportForm
    formfield_overrides = {
        JSONField: {"widget": JSONEditorWidget},
    }
    list_filter = (
        ("dump", RelatedDropdownFilter),
        ResultListFilter,
        "updated_at",
        ("plugin", RelatedDropdownFilter),
    )

    def get_export_resource_kwargs(self, request, **kwargs):
        """Pass the dumps chosen in the export form to the resource."""
        if export_form := kwargs.get("export_form"):
            kwargs.update(dump_ids=export_form.cleaned_data["dump"])
        return kwargs


class ValueResource(resources.ModelResource):
    """Import/export resource for plugin rows (Result referenced by natural key)."""

    result = fields.Field(
        column_name="result",
        attribute="result",
        widget=ForeignKeyWidget(Result, use_natural_foreign_keys=True),
    )

    def __init__(self, **kwargs):
        super().__init__()
        self.dump_ids = kwargs.get("dump_ids")

    def filter_export(self, queryset, **kwargs):
        """Limit the export to the rows of the dumps chosen in the export form."""
        if self.dump_ids:
            return queryset.filter(result__dump__pk__in=self.dump_ids)
        return queryset.all()

    class Meta:
        model = Value
        import_id_fields = ("result", "value")
        batch_size = 10000
        exclude = ("id",)
        skip_diff = True
        use_bulk = True
        force_init_instance = True


@admin.register(Value)
class ValueAdmin(ImportExportModelAdmin):
    """Admin for plugin rows with import/export filtered by dump."""

    list_display = ("result__dump__name", "result__plugin__name")
    search_fields = ("result__dump__name", "result__plugin__name")
    resource_classes = [ValueResource]
    export_form_class = SelectDumpExportForm
    skip_import_confirm = True
    formfield_overrides = {
        JSONField: {"widget": JSONEditorWidget},
    }
    list_filter = (
        ("result__dump", RelatedDropdownFilter),
        ("result__plugin", RelatedDropdownFilter),
    )

    def get_export_resource_kwargs(self, request, **kwargs):
        """Pass the dumps chosen in the export form to the resource."""
        if export_form := kwargs.get("export_form"):
            kwargs.update(dump_ids=export_form.cleaned_data["dump"])
        return kwargs


class AuthorWidget(ForeignKeyWidget):
    """Import widget resolving the dump author by name."""

    def clean(self, value, row=None, *args, **kwargs):
        """User with that name (created when missing); empty values fall back to the first user."""
        return (
            get_user_model().objects.get_or_create(name=value)[0]
            if value and value != ""
            else get_user_model().objects.first()
        )


class DumpResource(resources.ModelResource):
    """Import/export resource for dumps (author referenced by name)."""

    author = fields.Field(
        column_name="author",
        attribute="author",
        widget=AuthorWidget(settings.AUTH_USER_MODEL, field="name"),
    )

    class Meta:
        model = Dump
        import_id_fields = ("name",)
        exclude = ("id", "plugins", "folder")


@admin.register(Dump)
class DumpAdmin(ImportExportModelAdmin, GuardedModelAdminMixin, ExportActionMixin):
    """Admin for dumps with actions to grant or revoke visibility to users."""

    actions = ["assign_to_users", "remove_from_users"]
    list_display = ("name", "host", "author", "index", "status", "get_auth_users")
    search_fields = ["author__name", "name", "index", "host__name"]
    list_filter = ("author", "status", "created_at")
    exclude = ("suggested_symbols_path", "regipy_plugins", "banner")
    resource_classes = [DumpResource]

    def get_auth_users(self, obj):
        """Usernames with the ``can_see`` permission on the dump (single query via guardian)."""
        from guardian.shortcuts import get_users_with_perms

        usernames = get_users_with_perms(obj, only_with_perms_in=["can_see"]).values_list("username", flat=True)
        return ", ".join(usernames)

    get_auth_users.short_description = "Authorized Users"

    def assign_to_users(self, request, queryset):
        """Grant ``can_see`` on the selected dumps to the chosen users (two-step action form)."""
        if "apply" in request.POST:
            users = request.POST.getlist("authorized_users")
            for item in queryset:
                for user_pk in users:
                    user = get_user_model().objects.get(pk=user_pk)
                    assign_perm("can_see", user, item)
                    make_direct(user, item)
            self.message_user(request, f"{len(queryset)} dumps added to {len(users)} users")
            return HttpResponseRedirect(request.get_full_path())
        form = UserListForm(initial={"_selected_action": queryset.values_list("id", flat=True)})
        return render(
            request,
            "admin/dump_intermediate.html",
            context={
                "items": queryset,
                "form": form,
                "title": "Assign dumps to users",
                "action": "assign_to_users",
            },
        )

    def remove_from_users(self, request, queryset):
        """Revoke ``can_see`` on the selected dumps from the chosen users (two-step action form)."""
        if "apply" in request.POST:
            users = request.POST.getlist("authorized_users")
            for item in queryset:
                for user_pk in users:
                    user = get_user_model().objects.get(pk=user_pk)
                    remove_perm("can_see", user, item)
                    make_direct(user, item)
            self.message_user(request, f"{len(queryset)} dumps removed from {len(users)} users")
            return HttpResponseRedirect(request.get_full_path())
        form = UserListForm(initial={"_selected_action": queryset.values_list("id", flat=True)})
        return render(
            request,
            "admin/dump_intermediate.html",
            context={
                "items": queryset,
                "form": form,
                "title": "Remove dumps from users",
                "action": "remove_from_users",
            },
        )

    assign_to_users.short_description = "Assign dump to users"
    remove_from_users.short_description = "Remove dumps from users"

    def get_queryset(self, request):
        """Prefetch plugins for the list view."""
        return super().get_queryset(request).prefetch_related("plugins")


@admin.register(UserPlugin)
class UserPluginAdmin(admin.ModelAdmin):
    """Admin for per-user plugin settings: automatic run and execution override."""

    actions = [
        "enable",
        "disable",
        "allow_execution",
        "deny_execution",
        "reset_execution",
    ]

    def enable(self, request, queryset):
        """Run the selected plugins automatically on new dumps."""
        for item in queryset:
            item.automatic = True
            item.save()

    def disable(self, request, queryset):
        """Stop running the selected plugins automatically."""
        for item in queryset:
            item.automatic = False
            item.save()

    def allow_execution(self, request, queryset):
        """Let the users execute the selected plugins whatever the plugin minimum role (ReadOnly users stay blocked)."""
        queryset.update(can_execute=True)

    def deny_execution(self, request, queryset):
        """Forbid the users to execute the selected plugins."""
        queryset.update(can_execute=False)

    def reset_execution(self, request, queryset):
        """Drop the per-user override: the plugin minimum role applies again."""
        queryset.update(can_execute=None)

    enable.short_description = "Enable automatic run for selected"
    disable.short_description = "Disable automatic run for selected"
    allow_execution.short_description = "Explicitly ALLOW execution for selected"
    deny_execution.short_description = "Explicitly DENY execution for selected"
    reset_execution.short_description = "Reset execution to Role Default for selected"

    readonly_fields = (
        "user",
        "plugin",
    )

    list_display = (
        "user",
        "plugin",
        "automatic",
        "can_execute",
    )
    list_filter = (
        "plugin__operating_system",
        "automatic",
        "can_execute",
        "plugin__min_role",
        "user__username",
        "plugin__name",
    )
    search_fields = ["plugin__name", "user__username"]


class ServiceAdminForm(forms.ModelForm):
    """Service form: NetAPI needs no key and gets its default URL when none is given."""

    class Meta:
        model = Service
        fields = ("name", "url", "key", "proxy", "verify_ssl", "event_types")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from orochi.website.ioc import NETAPI_PRIVACY_NOTICE

        self.fields["key"].required = False
        self.fields["url"].required = False
        self.fields["name"].help_text = f"NetAPI needs no key or URL. Privacy: {NETAPI_PRIVACY_NOTICE}"

    def clean(self):
        from orochi.website.ioc import NETAPI_DEFAULT_URL

        cleaned = super().clean()
        if cleaned.get("name") == SERVICE_NETAPI:
            url = str(cleaned.get("url") or "").strip()
            if not url:
                cleaned["url"] = NETAPI_DEFAULT_URL
            elif url not in (NETAPI_DEFAULT_URL, NETAPI_DEFAULT_URL.rstrip("/")):
                self.add_error("url", f"NetAPI is only called at {NETAPI_DEFAULT_URL}, leave the field empty.")
        else:
            for field in ("key", "url"):
                if not cleaned.get(field) and field not in self.errors:
                    self.add_error(field, "This field is required.")
        return cleaned


@admin.register(Service)
class ServiceAdmin(admin.ModelAdmin):
    """Admin for external services (URL, encrypted key, proxy, TLS verification)."""

    form = ServiceAdminForm
    list_display = ("get_name_display", "url", "verify_ssl", "event_types")

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if obj.name == SERVICE_NETAPI:
            from orochi.website.ioc import NETAPI_PRIVACY_NOTICE

            messages.warning(request, f"NetAPI enabled. {NETAPI_PRIVACY_NOTICE}")


@admin.register(DumpIOC)
class DumpIOCAdmin(admin.ModelAdmin):
    """Admin for extracted indicators of compromise."""

    list_display = (
        "ioc_type",
        "value",
        "dump",
        "source_plugin",
        "threat_score",
        "is_malicious",
        "created_at",
    )
    list_filter = ("ioc_type", "is_malicious", "source_plugin")
    search_fields = ("value", "dump__name", "source_plugin")


@admin.register(Indicator)
class IndicatorAdmin(admin.ModelAdmin):
    """Admin for global IOC indicator archive and cached threat-intel enrichment (B2)."""

    list_display = ("ioc_type", "value", "threat_score", "is_malicious", "enriched_at", "updated_at")
    list_filter = ("ioc_type", "is_malicious")
    search_fields = ("value",)


@admin.register(Plugin)
class PluginAdmin(FileFormAdmin):
    """Admin for Volatility plugins: upload custom plugins, set minimum role and options."""

    form = PluginEditAdminForm
    add_form = PluginCreateAdminForm

    list_display = (
        "name",
        "comment",
        "operating_system",
        "min_role",
        "disabled",
        "local",
    )
    list_filter = (
        "disabled",
        "min_role",
        "operating_system",
        "local_dump",
        "vt_check",
        "clamav_check",
        "regipy_check",
        "maxmind_check",
        "local",
    )
    search_fields = ("name",)

    def get_form(self, request, obj=None, **kwargs):
        """Use the upload form when adding and the options form when editing."""
        defaults = {}
        if obj is None:
            defaults["form"] = self.add_form
        defaults |= kwargs
        return super().get_form(request, obj, **defaults)


@admin.register(CustomRule)
class CustomRulePluginAdmin(admin.ModelAdmin):
    """Admin for user YARA rule files."""

    list_display = ("name", "path", "public", "default", "user")
    list_filter = ("public", "default", "user")
    search_fields = ("name",)


admin.site.register(Folder)
admin.site.register(Case)
admin.site.register(Evidence)
admin.site.register(ReportTemplate)
admin.site.register(Host)


@admin.register(HostDiff)
class HostDiffAdmin(admin.ModelAdmin):
    """Diffs between consecutive dumps of a host (audit B4)."""

    list_display = ("host", "dump_before", "dump_after", "created_at")
    list_filter = ("host",)
    raw_id_fields = ("dump_before", "dump_after")


@admin.register(WatchlistHit)
class WatchlistHitAdmin(admin.ModelAdmin):
    """Rows matched by watchlists."""

    list_display = ("watchlist", "dump", "result", "created_at")
    list_filter = ("watchlist",)
    raw_id_fields = ("dump", "result", "value")


@admin.register(PlaybookRun)
class PlaybookRunAdmin(admin.ModelAdmin):
    """Runs of workflow playbooks on dumps (audit B3)."""

    list_display = ("playbook_id", "dump", "user", "status", "steps", "created_at")
    list_filter = ("status", "playbook_id")
    raw_id_fields = ("dump",)
    readonly_fields = ("workflow", "node_log", "waiting", "context")


admin.site.unregister(Group)
admin.site.unregister(TemporaryUploadedFile)


@admin.register(EventDelivery)
class EventDeliveryAdmin(admin.ModelAdmin):
    """Read-only outbox of SIEM/webhook deliveries (A2), with an action to retry failed rows."""

    list_display = ("event_type", "event_id", "service", "status", "attempts", "last_status_code", "created_at")
    list_filter = ("status", "service", "event_type")
    search_fields = ("event_id", "event_type")
    readonly_fields = [f.name for f in EventDelivery._meta.fields]
    actions = ["retry_now"]

    def has_add_permission(self, request):
        return False

    @admin.action(description="Retry the selected deliveries now")
    def retry_now(self, request, queryset):
        from django.utils import timezone

        from orochi.website.event_outbox import deliver

        pks = list(queryset.exclude(status=EventDelivery.STATUS_DELIVERED).values_list("pk", flat=True))
        EventDelivery.objects.filter(pk__in=pks).update(
            status=EventDelivery.STATUS_PENDING, attempts=0, next_attempt_at=timezone.now()
        )
        done = sum(1 for pk in pks if deliver(pk) == EventDelivery.STATUS_DELIVERED)
        self.message_user(request, f"{done} of {len(pks)} deliveries sent.")


@admin.register(TaskLog)
class TaskLogAdmin(admin.ModelAdmin):
    """Admin for background tasks with re-run and mark-as-failed actions."""

    list_display = (
        "name",
        "task_id",
        "status_badge",
        "created_at",
        "updated_at",
        "error",
        "result",
    )
    list_filter = ("status", "name")
    search_fields = ("task_id", "name")
    readonly_fields = (
        "task_id",
        "name",
        "status",
        "created_at",
        "updated_at",
        "error",
        "result",
    )
    actions = ["run_selected_tasks", "mark_as_failed"]

    def status_badge(self, obj):
        """Colored status badge for the list view."""
        colors = {
            "Submitted": "#eab308",
            "Running": "#3b82f6",
            "Completed": "#10b981",
            "Failed": "#ef4444",
        }
        color = colors.get(obj.status, "#6b7280")
        return format_html(
            '<span style="display:inline-block; padding:2px 8px; border-radius:4px; font-weight:bold; color:#fff; background-color:{};">{}</span>',
            color,
            obj.status,
        )

    status_badge.short_description = "Status"

    @admin.action(description="Run / Re-run selected tasks")
    def run_selected_tasks(self, request, queryset):
        """Enqueue again the supported maintenance tasks (plugin, symbol, YARA sync and cache build)."""
        enqueued_count = 0
        unsupported = []

        for task_log in queryset:
            name = task_log.name
            task_obj = None
            if name in ["sync_volatility_plugins", "_sync_volatility_plugins"]:
                from orochi.website.tasks import sync_volatility_plugins

                task_obj = sync_volatility_plugins
            elif name in ["sync_volatility_symbols", "_sync_volatility_symbols"]:
                from orochi.website.tasks import sync_volatility_symbols

                task_obj = sync_volatility_symbols
            elif name in [
                "build_cache_in_background",
                "_build_cache_in_background",
            ]:
                from orochi.website.tasks import build_cache_in_background

                task_obj = build_cache_in_background
            elif name in ["sync_yara_rules", "_sync_yara_rules"]:
                from orochi.ya.tasks import sync_yara_rules

                task_obj = sync_yara_rules

            if task_obj:
                try:
                    task_obj.enqueue()
                    enqueued_count += 1
                except Exception as e:
                    self.message_user(
                        request,
                        f"Failed to enqueue {name}: {e}",
                        level=messages.ERROR,
                    )
            else:
                unsupported.append(name)

        if enqueued_count:
            self.message_user(
                request,
                f"{enqueued_count} task(s) successfully enqueued to run on workers.",
                level=messages.SUCCESS,
            )
        if unsupported:
            self.message_user(
                request,
                f"Unsupported task type for re-running: {', '.join(set(unsupported))}",
                level=messages.WARNING,
            )

    @admin.action(description="Mark selected tasks as Failed / Cancelled")
    def mark_as_failed(self, request, queryset):
        """Mark submitted or running tasks as failed (e.g. lost after a worker restart)."""
        updated = queryset.filter(status__in=["Submitted", "Running"]).update(
            status="Failed",
            error="Manually cancelled / marked failed by administrator",
        )
        self.message_user(
            request,
            f"{updated} task(s) marked as Failed.",
            level=messages.SUCCESS,
        )


@admin.register(DumpNarrative)
class DumpNarrativeAdmin(admin.ModelAdmin):
    """Admin for AI triage narratives."""

    list_display = ("dump", "model_name", "author", "created_at")
    list_filter = (
        ("dump", RelatedDropdownFilter),
        "model_name",
        "created_at",
    )
    search_fields = ("dump__name", "raw_narrative", "model_name")


@admin.register(Playbook)
class PlaybookAdmin(admin.ModelAdmin):
    """Admin for incident response playbooks."""

    list_display = ("name", "playbook_id", "operating_system", "user", "created_at")
    list_filter = ("operating_system", "created_at")
    search_fields = ("name", "playbook_id", "description")
    filter_horizontal = ("plugins",)


class DetectionRuleAdminForm(forms.ModelForm):
    """Validates Sigma, YARA, Text, IOC and Suppression definitions before saving in Django Admin."""

    class Meta:
        model = DetectionRule
        fields = [
            "name",
            "slug",
            "description",
            "engine",
            "mode",
            "owner",
            "visibility",
            "enabled",
            "operating_system",
            "plugin_filter",
            "plugins",
            "definition",
            "custom_rule",
            "scope",
            "host",
            "case",
            "reason",
            "expires_at",
            "config",
        ]

    def clean(self):
        from orochi.website.rules_engine import RuleValidationError, validate_rule_payload

        cleaned = super().clean()
        engine = cleaned.get("engine")
        mode = cleaned.get("mode")
        if engine and mode:
            try:
                validate_rule_payload(
                    engine=engine,
                    mode=mode,
                    definition=cleaned.get("definition") or "",
                    custom_rule=cleaned.get("custom_rule"),
                    visibility=cleaned.get("visibility") or DetectionRule.VISIBILITY_PRIVATE,
                    scope=cleaned.get("scope") or DetectionRule.SCOPE_GLOBAL,
                    host=cleaned.get("host"),
                    case=cleaned.get("case"),
                    config=cleaned.get("config") or {},
                )
            except RuleValidationError as exc:
                self.add_error("definition", str(exc))
        return cleaned


@admin.register(DetectionRule)
class DetectionRuleAdmin(admin.ModelAdmin):
    """Unified Detection, Watchlist, Standing Hunt & Suppression rule registry."""

    form = DetectionRuleAdminForm
    list_display = ("name", "slug", "mode", "engine", "visibility", "scope", "enabled", "owner", "updated_at")
    list_filter = ("mode", "engine", "visibility", "scope", "enabled")
    search_fields = ("name", "slug", "description", "definition", "reason")
    prepopulated_fields = {"slug": ("name",)}
    filter_horizontal = ("plugins",)
    readonly_fields = ("created_at", "updated_at", "legacy_kind", "legacy_id")
    actions = ["enable_selected", "disable_selected"]

    def save_model(self, request, obj, form, change):
        if not obj.owner_id:
            obj.owner = request.user
        super().save_model(request, obj, form, change)

    @admin.action(description="Enable selected rules")
    def enable_selected(self, request, queryset):
        queryset.update(enabled=True)

    @admin.action(description="Disable selected rules")
    def disable_selected(self, request, queryset):
        queryset.update(enabled=False)


admin.site.site_header = "Orochi Admin"
admin.site.site_title = "Orochi Admin Portal"
admin.site.index_title = "Welcome to Orochi"
