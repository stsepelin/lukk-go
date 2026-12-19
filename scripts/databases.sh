#!/bin/sh
# Use only disposable databases. No host database or volume is mounted.
set -eu
cd "$(dirname "$0")/.."
with_mariadb=false
if [ "${1:-}" = --mariadb ]; then
  with_mariadb=true
  shift
fi
case "${1:-}" in
  ""|--coverage) ;;
  *) echo "usage: $0 [--mariadb] [--coverage [profile]]" >&2; exit 2 ;;
esac
# Never inherit a host MariaDB URL when running the disposable suite.
unset LUKK_TEST_MARIADB
password=$(openssl rand -hex 24)
pg=''
my=''
ma=''
cleanup() {
  for container in "$ma" "$my" "$pg"; do
    if [ -n "$container" ]; then docker stop -t 2 "$container" >/dev/null || true; fi
  done
}
trap cleanup EXIT
pg=$(docker run --rm -d -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=lukk -p 127.0.0.1::5432 postgres:17-alpine)
my=$(docker run --rm -d -e MYSQL_ROOT_PASSWORD="$password" -e MYSQL_DATABASE=lukk -e MYSQL_USER=lukk -e MYSQL_PASSWORD="$password" -p 127.0.0.1::3306 mysql:8.4)
if [ "$with_mariadb" = true ]; then
  # 11.4 needs an explicit opt-in to reproduce newer MariaDB snapshot conflicts.
  ma=$(docker run --rm -d -e MARIADB_ROOT_PASSWORD="$password" -e MARIADB_DATABASE=lukk -e MARIADB_USER=lukk -e MARIADB_PASSWORD="$password" -p 127.0.0.1::3306 mariadb:11.4 --innodb-snapshot-isolation=ON)
fi
ready() {
  case "$1" in
    "$pg") docker exec "$1" pg_isready -h 127.0.0.1 -U postgres ;;
    "$my") docker exec "$1" mysqladmin ping -h127.0.0.1 ;;
    "$ma") docker exec "$1" healthcheck.sh --connect --innodb_initialized ;;
  esac
}
for db in "$pg" "$my" "$ma"; do
  [ -n "$db" ] || continue
  attempts=0
  until ready "$db" >/dev/null 2>&1; do
    attempts=$((attempts+1))
    [ "$attempts" -le 90 ] || { echo "Database $db did not become ready" >&2; exit 1; }
    sleep 1
  done
done
export LUKK_TEST_POSTGRES="postgres://postgres:$password@$(docker port "$pg" 5432)/lukk?sslmode=disable"
export LUKK_TEST_MYSQL="mysql://lukk:$password@$(docker port "$my" 3306)/lukk"
if [ -n "$ma" ]; then
  isolation=$(docker exec "$ma" sh -ec 'MYSQL_PWD="$MARIADB_PASSWORD" mariadb -h127.0.0.1 -ulukk -Nse "SELECT @@innodb_snapshot_isolation,@@tx_isolation"')
  if [ "$isolation" != "$(printf '1\tREPEATABLE-READ')" ]; then
    echo "Expected MariaDB REPEATABLE READ with InnoDB snapshot isolation enabled" >&2
    exit 1
  fi
  export LUKK_TEST_MARIADB="mariadb://lukk:$password@$(docker port "$ma" 3306)/lukk"
fi
if [ "${1:-}" = --coverage ]; then
  profile=${2:-coverage.out}
  go test -tags integration -count=1 -race -coverpkg=./... -coverprofile="$profile" -timeout=8m ./...
  go tool cover -func="$profile" | tail -1
  # The same block can occur once per test binary. Count it once and
  # require at least one execution across all binaries, without rounding.
  awk '
    NR == 1 { next }
    { statements[$1] = $2; hits[$1] += $3 }
    END {
      for (block in statements) {
        total += statements[block]
        if (hits[block] == 0 && statements[block] > 0) {
          print "Uncovered", block
          missed += statements[block]
        }
      }
      printf "Covered %d of %d Go statements\n", total - missed, total
      exit (total == 0 || missed > 0)
    }
  ' "$profile"
  exit
fi
go test -tags integration -count=1 -race -run '^TestDatabaseEngines$' -v -timeout=3m .
