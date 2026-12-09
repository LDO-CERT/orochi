from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404
from django.template.loader import render_to_string
from django.views.decorators.http import require_http_methods

from orochi.website.views.common import is_not_readonly, pk_param, role_required
from orochi.ya.forms import EditRuleForm, RuleForm
from orochi.ya.models import Rule


@require_http_methods(["GET"])
@login_required
@role_required(is_not_readonly)
def detail(request):
    """Form to edit a rule the user can see: public rules or rules of the user's own rulesets (``?pk=``)."""
    visible = Rule.objects.filter(Q(ruleset__user__isnull=True) | Q(ruleset__user=request.user))
    rule = get_object_or_404(visible, pk=pk_param(request.GET.get("pk")))
    try:
        with open(rule.path, "rb") as f:
            rule_data = f.read()
        return JsonResponse(
            {
                "html_form": render_to_string(
                    "ya/partial_rule_edit.html",
                    {
                        "form": EditRuleForm(
                            initial={
                                "text": "".join(rule_data.decode("utf-8", "replace")),
                                "pk": rule.pk,
                            }
                        ),
                        "id": rule.pk,
                    },
                    request=request,
                )
            }
        )
    except UnicodeDecodeError as e:
        raise Http404 from e


@login_required
@role_required(is_not_readonly)
def upload(request):
    """Form to upload yara files in rule management"""
    return JsonResponse(
        {
            "html_form": render_to_string(
                "ya/partial_rule_upload.html",
                {"form": RuleForm()},
                request=request,
            )
        }
    )
