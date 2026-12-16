#!/usr/bin/env bash
# Build the test-postgres image and run the replay tests against each PostgreSQL version.
# The image and PostgreSQL containers share a Docker network, as in the README.
set -euo pipefail

cd "$(dirname "$0")/.."

versions="${POSTGRES_VERSIONS:-16 17 18}"
image="${TEST_POSTGRES_IMAGE:-saml-glovebox-test-postgres}"
if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
  image="${image}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-0}"
fi
prefix="saml-glovebox-pg-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$$"

build=(docker build --load)
if [[ -n "${DOCKER_PLATFORM:-}" ]]; then
  build+=(--platform "$DOCKER_PLATFORM")
fi
if [[ -n "${VERSION:-}" ]]; then
  build+=(--build-arg "VERSION=$VERSION")
fi

cleanup() {
  for version in $versions; do
    name="${prefix}-${version}"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
  done
  if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
    docker image rm "$image" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

"${build[@]}" --target test-postgres -t "$image" .

for version in $versions; do
  name="${prefix}-${version}"
  echo "PostgreSQL ${version}"
  docker network create "$name" >/dev/null
  docker run -d --name "$name" --network "$name" \
    -e POSTGRES_USER=saml_glovebox \
    -e POSTGRES_PASSWORD=saml_glovebox \
    -e POSTGRES_DB=saml_glovebox \
    "postgres:${version}" >/dev/null
  ready=0
  for attempt in $(seq 1 30); do
    if docker exec "$name" pg_isready --username saml_glovebox >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 2
  done
  if [[ "$ready" != 1 ]]; then
    docker logs "$name"
    exit 1
  fi
  docker run --rm --network "$name" \
    -e SAML_GLOVEBOX_POSTGRES_URL="postgresql://saml_glovebox:saml_glovebox@${name}:5432/saml_glovebox" \
    "$image"
  docker rm -f "$name" >/dev/null
  docker network rm "$name" >/dev/null
done
