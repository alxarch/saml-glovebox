#!/usr/bin/env bash
# Build the PostgreSQL test images and run the replay tests against each PostgreSQL
# version. The test images and PostgreSQL containers share a Docker network, as in the
# README: test-postgres tests the SQL layer and test-python-postgres tests the Python SDK
# guard against it.
#
# TEST_POSTGRES_EXECUTABLE is the path, from the root of the repository, of an executable for the
# platform of the images: the images get that file and nothing is compiled. Without it, they get an
# executable that the Dockerfile builds from the source.
set -euo pipefail

cd "$(dirname "$0")/.."

versions="${POSTGRES_VERSIONS:-16 17 18}"
image="${TEST_POSTGRES_IMAGE:-saml-glovebox-test-postgres}"
python_image="${TEST_PYTHON_POSTGRES_IMAGE:-saml-glovebox-test-python-postgres}"
if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
  image="${image}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-0}"
  python_image="${python_image}-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT:-0}"
fi
prefix="saml-glovebox-pg-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$$"

build=(docker build --load)
if [[ -n "${DOCKER_PLATFORM:-}" ]]; then
  build+=(--platform "$DOCKER_PLATFORM")
fi
if [[ -n "${VERSION:-}" ]]; then
  build+=(--build-arg "VERSION=$VERSION")
fi

context=""
cleanup() {
  if [[ -n "$context" ]]; then
    rm -rf "$context"
  fi
  for version in $versions; do
    name="${prefix}-${version}"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
  done
  if [[ -n "${GITHUB_RUN_ID:-}" ]]; then
    docker image rm "$image" >/dev/null 2>&1 || true
    docker image rm "$python_image" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

# A build context with the name of a stage replaces that stage: here, the stage `build`.
# An artifact of GitHub Actions has no execute permission.
if [[ -n "${TEST_POSTGRES_EXECUTABLE:-}" ]]; then
  context="$(mktemp -d)"
  mkdir -p "$context/project/build"
  cp "$TEST_POSTGRES_EXECUTABLE" "$context/project/build/saml-glovebox"
  chmod 755 "$context/project/build/saml-glovebox"
  build+=(--build-context "build=$context")
fi

"${build[@]}" --target test-postgres -t "$image" .
"${build[@]}" --target test-python-postgres -t "$python_image" .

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
  docker run --rm --network "$name" \
    -e PGUSER=saml_glovebox \
    -e PGPASSWORD=saml_glovebox \
    -e PGHOST="$name" \
    -e PGPORT=5432 \
    -e PGDATABASE=saml_glovebox \
    "$python_image"
  docker rm -f "$name" >/dev/null
  docker network rm "$name" >/dev/null
done
