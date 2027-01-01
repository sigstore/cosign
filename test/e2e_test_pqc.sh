#!/usr/bin/env bash
#
# Copyright 2026 The Sigstore Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Runs the ML-DSA e2e tests against a local OIDC provider, Fulcio, timestamp
# authority and Rekor v3. Run it from the root of the repository.

set -o errexit
set -o nounset
set -o pipefail

FULCIO_VERSION=v1.10.2
TSA_VERSION=$(go list -m -f '{{.Version}}' github.com/sigstore/timestamp-authority/v2)
REKOR_VERSION=$(go list -m -f '{{.Version}}' github.com/sigstore/rekor-tiles/v2)
OIDC_ISSUER=http://localhost:8080
REKOR_HOST=localhost:3000

dir=$(mktemp -d)
pids=()

cleanup() {
    status=$?
    if (( ${#pids[@]} > 0 )); then
        kill "${pids[@]}" || true
        wait "${pids[@]}" || true
    fi
    if (( status != 0 )); then
        tail -n 50 "$dir"/*.log || true
    fi
    rm -rf "$dir"
}
trap cleanup EXIT

# start <name> <health check URL> <command...>
start() {
    local name=$1 url=$2
    shift 2
    echo "starting $name"
    "$@" > "$dir/$name.log" 2>&1 &
    pids+=($!)
    curl --silent --fail --output /dev/null --retry 30 --retry-delay 1 --retry-connrefused "$url"
}

echo "building services"
export GOBIN="$dir/bin"
git clone --quiet --depth 1 https://github.com/sigstore/scaffolding.git "$dir/scaffolding"
(cd "$dir/scaffolding/actions/setup-sigstore-env/fakeoidc" && GOWORK=off go build -o "$GOBIN/fakeoidc" .)
go install "github.com/sigstore/fulcio@$FULCIO_VERSION"
go install "github.com/sigstore/timestamp-authority/v2/cmd/timestamp-server@$TSA_VERSION"
go install "github.com/sigstore/rekor-tiles/v2/cmd/rekor-server/posix@$REKOR_VERSION"

go run ./test/cmd/pqckeys -dir "$dir" -password e2e
cat > "$dir/oidc-config.json" <<EOC
{
  "OIDCIssuers": {
    "$OIDC_ISSUER": {
      "IssuerURL": "$OIDC_ISSUER",
      "ClientID": "sigstore",
      "Type": "email"
    }
  }
}
EOC

start fakeoidc "$OIDC_ISSUER/.well-known/openid-configuration" "$GOBIN/fakeoidc"

# Fulcio, Rekor and the timestamp authority use the same metrics port by default
start fulcio http://localhost:5555/api/v2/trustBundle \
    "$GOBIN/fulcio" serve --ca ephemeralca --experimental-enable-pqc \
    --config-path "$dir/oidc-config.json" \
    --port 5555 --grpc-port 5554 --metrics-port 2113

# The timestamp authority's in-memory signer doesn't support ML-DSA
start tsa http://localhost:3004/api/v1/timestamp/certchain \
    "$GOBIN/timestamp-server" serve --port 3004 --disable-ntp-monitoring --experimental-enable-pqc \
    --timestamp-signer file --file-signer-key-path "$dir/tsa.key" --file-signer-passwd e2e \
    --certificate-chain-path "$dir/tsa-chain.pem"

# The log signs its checkpoints with this hostname, which has to match the log's URL in the trusted root
start rekor "http://$REKOR_HOST/healthz" \
    "$GOBIN/posix" serve-identity --hostname "$REKOR_HOST" \
    --storage-dir "$dir/rekor" --signer-filepath "$dir/rekor.key" \
    --checkpoint-interval 1s --oidc-config "$dir/oidc-config.json" \
    --http-metrics-port 2114

echo "running tests"
export OIDC_URL="$OIDC_ISSUER"
export REKOR_URL="http://$REKOR_HOST"
export REKOR_PUBLIC_KEY="$dir/rekor.pub"
go test -tags=e2e,pqc -v ./test/... -run TestPQC
