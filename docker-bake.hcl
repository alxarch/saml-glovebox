# The targets of the Dockerfile, with their arguments, for `docker buildx bake`:
#
#   docker buildx bake                  the tested release executable in dist/
#   docker buildx bake test-gcverify    the gcverify build, its unit tests and core
#   docker buildx bake test-core        one group of the integration tests (and the others)
#   docker buildx bake lint
#   PLATFORMS=linux/arm64 docker buildx bake untested
#
# A plain `docker build --target NAME .` builds the same stages: this file only names them.

variable "VERSION" {
  default = "0.0.0"
}

# A comma-separated list for --platform. Empty: the platform of the builder.
variable "PLATFORMS" {
  default = ""
}

# 0 for a builder with no Landlock (Dockerfile, test-files). Not for a release.
variable "REQUIRE_LANDLOCK" {
  default = "1"
}

group "default" {
  targets = ["release"]
}

target "_common" {
  dockerfile = "Dockerfile"
  context    = "."
  platforms  = PLATFORMS == "" ? [] : split(",", PLATFORMS)
  args = {
    VERSION          = VERSION
    REQUIRE_LANDLOCK = REQUIRE_LANDLOCK
  }
}

# The tested executable and the license notices, in dist/ (dist/<platform>/ for more than one
# platform).
target "release" {
  inherits = ["_common"]
  target   = "saml-glovebox"
  output   = ["type=local,dest=dist"]
}

# The executable without the tests, for a platform that the builder cannot run.
target "untested" {
  inherits = ["_common"]
  target   = "untested"
  output   = ["type=local,dest=dist"]
}

target "test" {
  inherits = ["_common"]
  target   = "test"
  output   = ["type=cacheonly"]
}

# One group of the integration tests: test-core, test-saml, test-metadata, test-mutation,
# test-limits (it runs the others first), and test-unit.
target "test-group" {
  name     = "test-${g}"
  inherits = ["_common"]
  matrix = {
    g = ["core", "saml", "metadata", "mutation", "limits", "unit"]
  }
  target = "test-${g}"
  output = ["type=cacheonly"]
}

# The gcverify build (mk/config/gcverify.mk), its unit tests and the core group, with the libpizlo.so
# of lib_FILC_RUNTIME (gcverify, test or test_gcverify). Empty: the normal runtime.
variable "FILC_RUNTIME" {
  default = "gcverify"
}

target "test-gcverify" {
  inherits = ["_common"]
  target   = "test-gcverify"
  args = {
    FILC_RUNTIME = FILC_RUNTIME
  }
  output = ["type=cacheonly"]
}

target "lint" {
  inherits = ["_common"]
  target   = "lint"
  output   = ["type=cacheonly"]
}

target "analyze" {
  inherits = ["_common"]
  target   = "analyze"
  output   = ["type=cacheonly"]
}

target "test-python" {
  inherits = ["_common"]
  target   = "test-python"
  output   = ["type=cacheonly"]
}

# The images of tools/test-postgres.sh.
target "test-postgres" {
  inherits = ["_common"]
  target   = "test-postgres"
  tags     = ["saml-glovebox-test-postgres"]
  output   = ["type=docker"]
}

target "test-python-postgres" {
  inherits = ["_common"]
  target   = "test-python-postgres"
  tags     = ["saml-glovebox-test-python-postgres"]
  output   = ["type=docker"]
}

# The image of the dev container (.devcontainer/devcontainer.json).
target "dev" {
  inherits = ["_common"]
  target   = "dev"
  tags     = ["saml-glovebox-dev"]
  output   = ["type=docker"]
}
