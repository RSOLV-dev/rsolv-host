# shellcheck shell=bash
# fetch <url> <sha256> <file>: downloads, then fails unless the file matches.
# curl retries transient network failures (refused or reset connections,
# timeouts, 5xx) on its own; the hash check runs once, after the download, so
# a file that arrives but does not match fails the build and is never retried.
# Needs curl >= 7.71 (--retry-all-errors): the build image's jammy curl is 7.81.
fetch() {
  curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors --retry-connrefused \
    --connect-timeout 20 --max-time 600 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c -
}
