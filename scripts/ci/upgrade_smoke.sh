#!/usr/bin/env bash
# Release gate (#1672): data created by an old release survives the upgrade to the candidate image.
#
#   scripts/ci/upgrade_smoke.sh <release tag> <candidate image>
#
# The database starts on the PostgreSQL version of that release. When its major version differs from today's, it is
# moved with scripts/postgres/upgrade_postgres.sh, as the upgrade guide tells users to do.
# Everything it creates is named gate-* and removed at the end. Needs the git tags.
set -euo pipefail

TAG=$1
CANDIDATE=$2
PREVIOUS=${PREVIOUS_IMAGE_REPO:-ghcr.io/ldo-cert/orochi_django}:$TAG
WORK=$(mktemp -d)
NET=gate-upgrade

default_postgres() { grep -oE 'postgres:\$\{POSTGRES_VERSION:-[0-9.]+' | head -n 1 | sed 's/.*:-//'; }
OLD_PG=$(git show "$TAG:docker-compose.yml" | default_postgres)
NEW_PG=$(default_postgres < docker-compose.yml)
[ -n "$OLD_PG" ] && [ -n "$NEW_PG" ] || { echo "::error::cannot read the PostgreSQL versions"; exit 1; }

cleanup() {
  docker rm -f gate-django gate-postgres gate-redis >/dev/null 2>&1 || true
  docker volume ls -q | grep -E '^gate-pgdata(_backup_|$)' | xargs -r docker volume rm >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
mkdir -p "$WORK"

echo "== $TAG (PostgreSQL $OLD_PG) -> $CANDIDATE (PostgreSQL $NEW_PG)"
docker image inspect "$PREVIOUS" >/dev/null 2>&1 || docker pull -q "$PREVIOUS"

# An upgrade keeps the existing env file: both images run with the example of the previous release.
# docker --env-file keeps quotes literally: drop comments and the quotes around values
{ git show "$TAG:.envs/.local/.django.example"; echo; git show "$TAG:.envs/.local/.postgres"; } \
  | grep -vE '^\s*(#|$)' \
  | sed -E "s/^([A-Za-z_][A-Za-z0-9_]*)=(['\"])(.*)\2$/\1=\3/" \
  | grep -v '^DJANGO_SECRET_KEY=' > "$WORK/gate.env"
echo "DJANGO_SECRET_KEY=$(openssl rand -hex 32)" >> "$WORK/gate.env"

# The services live in a compose file because upgrade_postgres.sh recreates PostgreSQL through compose
cat > "$WORK/compose.yml" <<YML
name: gate-upgrade
services:
  postgres:
    image: postgres:\${POSTGRES_VERSION:-$OLD_PG}
    container_name: gate-postgres
    env_file: [gate.env]
    volumes: ["pgdata:/var/lib/postgresql/data"]
    networks: {gate: {aliases: [postgres]}}
  redis:
    image: redis:7.4.2
    container_name: gate-redis
    networks: {gate: {aliases: [redis]}}
volumes:
  pgdata: {name: gate-pgdata}
networks:
  gate: {name: $NET}
YML
env -u POSTGRES_VERSION docker compose -f "$WORK/compose.yml" up -d --quiet-pull

wait_for_postgres() {
  # The first start restarts the server after its setup, which only listens on the socket: ask over TCP
  for _ in $(seq 1 60); do
    docker exec gate-postgres pg_isready -q -h 127.0.0.1 && return 0
    sleep 1
  done
  echo "::error::PostgreSQL did not start"
  return 1
}
wait_for_postgres

run() { docker run --rm -i --network "$NET" --env-file "$WORK/gate.env" "$@"; }

echo "== create data with $TAG"
run "$PREVIOUS" python manage.py migrate --noinput
run "$PREVIOUS" python manage.py shell <<'PY'
import uuid

from django.contrib.auth import get_user_model
from guardian.shortcuts import assign_perm

from orochi.website.models import Dump, Folder, Plugin, Result

user = get_user_model().objects.create_user("gate-seed", "gate-seed@example.invalid", "gate-seed-password")
plugin, _ = Plugin.objects.get_or_create(name="windows.info.Info", defaults={"operating_system": "Windows"})
folder = Folder.objects.create(name="gate-folder", user=user)
dump = Dump.objects.create(
    name="gate-dump",
    operating_system="Windows",
    author=user,
    folder=folder,
    index=str(uuid.uuid1()),
    upload="uploads/gate-dump.raw",
)
assign_perm("website.can_see", user, dump)
Result.objects.get_or_create(dump=dump, plugin=plugin)
print("seeded", dump.index)
PY

if [ "${OLD_PG%%.*}" != "${NEW_PG%%.*}" ]; then
  echo "== move the database from PostgreSQL $OLD_PG to $NEW_PG"
  bash scripts/postgres/upgrade_postgres.sh --to "$NEW_PG" --no-prompt \
    -f "$WORK/compose.yml" -c gate-postgres -v gate-pgdata -b "$WORK/backup"
  wait_for_postgres
fi
running=$(docker exec gate-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SHOW server_version_num"')
[ "$((running / 10000))" = "${NEW_PG%%.*}" ] || { echo "::error::PostgreSQL is still $running"; exit 1; }

echo "== migrate with the candidate"
run "$CANDIDATE" python manage.py migrate --noinput

echo "== the data is still there"
run "$CANDIDATE" python manage.py shell <<'PY'
from django.contrib.auth import get_user_model

from orochi.website.models import Dump, Result

user = get_user_model().objects.get(username="gate-seed")
assert user.check_password("gate-seed-password")
dump = Dump.objects.select_related("folder", "author").get(name="gate-dump")
assert dump.author == user and dump.folder.name == "gate-folder"
assert user.has_perm("website.can_see", dump), "can_see permission lost in the upgrade"
result = Result.objects.select_related("plugin").get(dump=dump)
assert result.plugin.name == "windows.info.Info"
print("upgrade checks passed")
PY

echo "== the candidate serves the login page on the upgraded database"
docker run -d --name gate-django --network "$NET" --env-file "$WORK/gate.env" "$CANDIDATE" /start >/dev/null
for _ in $(seq 1 90); do
  code=$(docker exec gate-django curl -s -o /dev/null -w '%{http_code}' http://localhost:8000/accounts/login/ || true)
  if [ "$code" = "200" ]; then
    echo "== upgrade from $TAG passed"
    exit 0
  fi
  sleep 2
done
docker logs gate-django 2>&1 | tail -n 200
echo "::error::the candidate did not serve /accounts/login/ after the upgrade"
exit 1
