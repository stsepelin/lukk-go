#!/bin/sh
# Copy the sibling testbench into an ephemeral, offline container. Nothing
# in the sibling checkout is written or mounted into the container.
set -eu
cd "$(dirname "$0")/.."
here=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
run_reference() {

(
    cd ../lukk
    COPYFILE_DISABLE=1 tar -cf - --exclude='*.log' --exclude='*/.temp' vendor tests src config database phpunit.xml.dist composer.json composer.lock .github/scripts -C "$here/testdata" PhpContractTest.php PhpCommandTest.php PhpPasskeyTest.php PhpGuardTest.php scenarios.json
) | docker run --pull=never --rm -i --network none -w /tmp/lukk php:8.5-cli-bookworm sh -ec '
    tar --warning=no-unknown-keyword -xf -
    mv PhpContractTest.php PhpCommandTest.php PhpPasskeyTest.php scenarios.json tests/Feature/
    mv PhpGuardTest.php tests/Isolated/
    php -d memory_limit=768M -d zend.assertions=1 vendor/bin/pest tests/Feature/PhpContractTest.php tests/Feature/PhpCommandTest.php tests/Feature/PhpPasskeyTest.php tests/Isolated/PhpGuardTest.php --colors=never --compact
'
}

if ! run_reference >"$tmp/log" 2>&1; then
    tail -60 "$tmp/log" >&2
    exit 1
fi
sed -n 's/^LUKK_RESULT //p' "$tmp/log" >"$tmp/trace"
sed -n 's/^LUKK_GUARD //p' "$tmp/log" >"$tmp/guards"
sed -n 's/^LUKK_COMMAND //p' "$tmp/log" >"$tmp/commands"
test "$(wc -l <"$tmp/commands")" -eq 1
test -s "$tmp/trace"
test "$(wc -l <"$tmp/guards")" -eq 3
if [ "${1:-}" = --update ]; then
    cp "$tmp/trace" testdata/php-responses.jsonl
    cp "$tmp/commands" testdata/php-commands.json
    cp "$tmp/guards" testdata/php-guards.jsonl
else
    diff -u testdata/php-responses.jsonl "$tmp/trace"
    diff -u testdata/php-commands.json "$tmp/commands"
    diff -u testdata/php-guards.jsonl "$tmp/guards"
fi
grep -E 'Tests:|Duration:' "$tmp/log" || true
printf 'Compared command results, three guard policies and %s PHP responses\n' "$(wc -l <"$tmp/trace" | tr -d ' ')"
go test -count=1 -tags integration -run '^Test(PHPBehavior|PHPGuardPolicy|PHPCommands|PasskeySignedCeremonies|PasskeyCrossOriginFrame|PasskeyConfirmationHandle)$' .
