"""ARC-1: PostgreSQL pg_trgm GIN index on scalar JSONB values of website_value."""

from django.contrib.postgres.operations import TrigramExtension
from django.db import migrations


class Migration(migrations.Migration):
    atomic = False

    dependencies = [
        ("website", "0106_event_delivery"),
    ]

    operations = [
        TrigramExtension(),
        migrations.RunSQL(
            sql="""
            CREATE OR REPLACE FUNCTION orochi_jsonb_values_text(data jsonb)
            RETURNS text
            LANGUAGE sql
            IMMUTABLE
            STRICT
            AS $$
              SELECT COALESCE(
                string_agg(j.v #>> '{}', ' '),
                ''
              )
              FROM jsonb_path_query(data, 'strict $.**') AS j(v)
              WHERE jsonb_typeof(j.v) NOT IN ('object', 'array', 'null')
            $$;
            """,
            reverse_sql="DROP FUNCTION IF EXISTS orochi_jsonb_values_text(jsonb);",
        ),
        migrations.RunSQL(
            sql="""
            CREATE INDEX CONCURRENTLY IF NOT EXISTS value_values_trgm_idx
            ON website_value
            USING gin (orochi_jsonb_values_text(value) gin_trgm_ops);
            """,
            reverse_sql="DROP INDEX CONCURRENTLY IF EXISTS value_values_trgm_idx;",
        ),
    ]
