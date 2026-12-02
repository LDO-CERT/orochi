"""SQL-side sorting and per-column filtering of plugin result rows stored in ``Value.value`` (JSONB).

The DataTables workbench used to load every row into Python to sort or filter it; these helpers express
the same ordering and matching rules as PostgreSQL expressions so only the requested page leaves the DB.
"""

from __future__ import annotations

from django.db.models import (
    Case,
    DecimalField,
    F,
    Func,
    IntegerField,
    Q,
    QuerySet,
    TextField,
    When,
)
from django.db.models import Value as V
from django.db.models.fields.json import KeyTextTransform, KeyTransform
from django.db.models.functions import Cast, Collate, Lower, NullIf

# Text Python's float() would accept as a plain number (inf/nan/underscores are treated as text).
_NUMERIC_TEXT_RE = r"^\s*[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?\s*$"

# Values that are falsy in Python (``0``, ``False``, ``""``, ``[]``, ``{}``): a column filter never matches them.
_FALSY_JSON_VALUES = [0, False, "", [], {}]


class _ToNumeric(Func):
    """``(<text>)::numeric`` — exact for 64-bit addresses, unlike a float cast."""

    template = "(%(expressions)s)::numeric"
    output_field = DecimalField()


def _column_text(column: str):
    """Text value of a DataTables column: a dump/plugin annotation (``orochi_*``) or a JSONB key."""
    if column == "orochi_color":
        return NullIf(F(column), V(""))
    if column.startswith("orochi_"):
        return Cast(F(column), TextField())
    return KeyTextTransform(column, "value")


def apply_json_column_filters(qs: QuerySet, filters: dict[str, str]) -> QuerySet:
    """Keep rows whose JSONB key contains the filter text (case-sensitive), like ``k_filter in str(v)``.

    Missing, ``null`` and falsy values never match, as in the former Python post-filter.
    """
    for idx, (key, needle) in enumerate(filters.items()):
        text_alias, json_alias = f"_colf_txt_{idx}", f"_colf_json_{idx}"
        qs = (
            qs.alias(**{text_alias: KeyTextTransform(key, "value"), json_alias: KeyTransform(key, "value")})
            .filter(**{f"{text_alias}__contains": needle})
            .exclude(**{f"{json_alias}__in": _FALSY_JSON_VALUES})
        )
    return qs


def apply_column_sort(qs: QuerySet, column: str | None, descending: bool) -> QuerySet:
    """Order rows by one column in SQL, mirroring the workbench's mixed-type sort.

    Groups: numbers (JSON numbers and numeric strings, compared numerically) < other text (compared
    lower-cased, code-point order) < empty (``null``, missing key, ``"-"``). ``descending`` reverses the
    whole order; ties keep ``id`` order. ``column=None`` (e.g. the ``actions`` column) orders by ``id`` only.
    """
    if column is None:
        return qs.order_by("id")
    qs = qs.alias(_sort_txt=_column_text(column))
    qs = qs.alias(
        _sort_grp=Case(
            When(Q(_sort_txt__isnull=True) | Q(_sort_txt="-"), then=V(2)),
            When(_sort_txt__regex=_NUMERIC_TEXT_RE, then=V(0)),
            default=V(1),
            output_field=IntegerField(),
        )
    )
    qs = qs.alias(
        _sort_num=Case(When(_sort_grp=0, then=_ToNumeric(F("_sort_txt"))), default=None, output_field=DecimalField()),
        _sort_str=Case(
            When(_sort_grp=1, then=Collate(Lower(F("_sort_txt")), "C")),
            default=None,
            output_field=TextField(),
        ),
    )
    keys = ("_sort_grp", "_sort_num", "_sort_str")
    if descending:
        return qs.order_by(*(F(k).desc(nulls_last=True) for k in keys), "id")
    return qs.order_by(*(F(k).asc(nulls_last=True) for k in keys), "id")
