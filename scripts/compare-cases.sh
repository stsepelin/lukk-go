#!/bin/sh
# Run the original Pest cases on a private copy. The observer never edits a
# checkout or a dependency. Only synthetic, allowlisted policy inputs and
# outputs are sent to the Go test binary, in a private temporary directory.
set -eu
cd "$(dirname "$0")/.."
case "${1:-}" in
  "") export LUKK_UPDATE_CASES=0 ;;
  --update) export LUKK_UPDATE_CASES=1 ;;
  *) echo "usage: $0 [--update]" >&2; exit 2 ;;
esac
here=$PWD
tmp=$(mktemp -d)
pg=''
cleanup() {
  if [ -n "$pg" ]; then docker stop -t 2 "$pg" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/php"
(
  cd ../lukk
  COPYFILE_DISABLE=1 tar -cf - --exclude='*.log' --exclude='*/.temp' vendor tests src config database phpunit.xml.dist composer.json composer.lock .github/scripts
) | (cd "$tmp/php"; tar -xf -)
(
  cd "$tmp/php"
  php -d memory_limit=1G vendor/bin/pest --list-tests --colors=never > "$tmp/names"
  php "$here/testdata/observe-cases.php"
)
# ConcurrencyTestCase requires this port and recreates its schema. Only
# enable the tests after our own disposable server binds successfully.
pg=$(docker run --rm -d -e POSTGRES_PASSWORD=lukk -e POSTGRES_USER=lukk -e POSTGRES_DB=lukk -p 127.0.0.1:55432:5432 postgres:17-alpine)
for i in $(seq 1 50); do
  if docker exec "$pg" pg_isready -h 127.0.0.1 -U lukk >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$pg" pg_isready -h 127.0.0.1 -U lukk
(
  cd "$tmp/php"
  LUKK_TEST_PGSQL=1 LUKK_TEST_ENGINE=pgsql php -d memory_limit=1G vendor/bin/pest --compact --colors=never --fail-on-skipped --log-junit "$tmp/junit.xml"
)
# Replay the competing writes on the same server, in a fresh database
# with the Go schema. Never connect to a host application's database.
docker exec "$pg" createdb -U lukk lukk_replay
LUKK_REPLAY_POSTGRES=1 LUKK_CASES="$tmp" go test -count=1 -tags 'integration conformance' -timeout=8m -v -run '^TestPHPCaseReplay$' .
