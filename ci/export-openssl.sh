#!/usr/bin/env bash
# Export the recipe of OpenSSL with the option enable_ktls into the local Conan cache.
#
# The recipe of ConanCenter has no such option yet, and OpenSSL is built without kernel TLS unless it is asked for.
# libapsio works with the original recipe too, but then OpenSSL encrypts everything. Remove this when the option is in
# ConanCenter.
#
# usage: ci/export-openssl.sh
#   OPENSSL_VERSION=<version>  another version that the recipe knows
#
# Use a series that gets security fixes: https://openssl-library.org/policies/releasestrat/. 3.5 does until April 2030. 3.6
# ended in November 2026, and the fixes of December never came to it. conanfile.py accepts only that series too.
set -euo pipefail

version=${OPENSSL_VERSION:-3.5.10}
commit=69e8d7b059d54fa4a31edfaac2de5daf8410d676
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dir=${DEPS_WORK:-build/deps}/conan-center-index

if [[ ! -d $dir/.git ]]; then
    mkdir -p "$dir"
    git -C "$dir" init --quiet
    git -C "$dir" remote add origin https://github.com/conan-io/conan-center-index.git
    git -C "$dir" config core.autocrlf false
    git -C "$dir" sparse-checkout set recipes/openssl
fi
git -C "$dir" fetch --quiet --depth 1 --filter=blob:none origin "$commit"
git -C "$dir" checkout --quiet --force --detach "$commit"
git -C "$dir" apply "$here/openssl-ktls.patch"
conan export "$dir/recipes/openssl/3.x.x" --version="$version"
