"""One-off migration of plugin results from Elasticsearch (Orochi < 2.0) to PostgreSQL.

Not a dependency of Orochi: install the client in the running container first, then start the
`es01` service of the "migration" compose profile with the old Elasticsearch data volume:

    docker compose --profile migration up -d es01
    docker compose exec django_wsgi uv pip install "elasticsearch<9" "elasticsearch-dsl<9"
    docker compose exec -e ELASTICSEARCH_URL=http://es01:9200 django_wsgi \
        python manage.py shell -c "import orochi.utils.elk_migrate"
"""

import os

try:
    from elasticsearch import Elasticsearch
    from elasticsearch_dsl import Search
except ImportError as exc:  # pragma: no cover - optional tooling
    raise SystemExit(
        'elk_migrate needs the Elasticsearch client: uv pip install "elasticsearch<9" "elasticsearch-dsl<9"'
    ) from exc

from orochi.website.defaults import RESULT_STATUS_ERROR, RESULT_STATUS_SUCCESS
from orochi.website.models import Result, Value
from orochi.ya.models import Rule

es_client = Elasticsearch([os.environ["ELASTICSEARCH_URL"]])

rules = Rule.objects.filter(rule__isnull=True)
for rule in rules:
    try:
        with open(rule.path, "rb") as f:
            rule.rule = f.read().decode("utf8", "replace")[:65000]
            rule.save()
    except Exception as e:
        print(e)


results = Result.objects.select_related("dump", "plugin").filter(
    result__in=[RESULT_STATUS_SUCCESS, RESULT_STATUS_ERROR]
)
for result in results:
    if Value.objects.filter(result=result).exists():
        continue
    index_name = f"{result.dump.index}_{result.plugin.name.lower()}"
    try:
        s = Search(using=es_client, index=index_name)
        values = []
        for hit in s.scan():
            if hit.meta.index.split("_")[0] == ".kibana":
                continue
            item = hit.to_dict()
            tmp = {
                k: v
                for k, v in item.items()
                if k
                not in (
                    "orochi_createdAt",
                    "orochi_os",
                    "orochi_plugin",
                    "down_path",
                )
            }
            values.append(Value(result=result, value=tmp))
            if len(values) >= 1000:
                Value.objects.bulk_create(values, batch_size=1000)
                values.clear()
        if values:
            Value.objects.bulk_create(values, batch_size=1000)
    except Exception as exc:
        print(f"Skipping {index_name}: {exc}")
