#!/bin/sh
# FieldGate release pipeline - the same steps on a laptop and in CI.
# ci/pipeline.sh [static|fuzz|build|vuln|system|techfile|all]
set -eu
cd "$(dirname "$0")/.."
STAGE=${1:-all}
stage() { [ "$STAGE" = all ] || [ "$STAGE" = "$1" ]; }
export PYTHONDONTWRITEBYTECODE=1          # no __pycache__ in the overlay
APP=image/overlay/opt/fieldgate
VERSION=$(sed -n 's/^version = //p' image/overlay/etc/fieldgate/fieldgate.conf)

if stage static; then
  echo "== static: threat model trace, SAST"
  (cd threatmodel && python3 trace.py)
  bandit -q -lll -ii $APP/*.py $APP/fieldgate-csr $APP/fieldgate-passwd $APP/fieldgate-opcua-user
  SEMGREP_ENABLE_VERSION_CHECK=0 semgrep scan -q --metrics=off --error \
    --config sast/fieldgate.semgrep.yaml $APP
fi

if stage fuzz; then
  echo "== fuzz: 60 seconds per target"
  cd fuzz
  python3 fuzz_modbus.py corpus -max_total_time=60 -timeout=1 -rss_limit_mb=512
  FIELDGATE_CONF=../image/overlay/etc/fieldgate/fieldgate.conf \
    python3 fuzz_opcua_write.py -max_total_time=60
  cd ..
fi

if stage build; then
  echo "== build: image $VERSION, SBOM, update bundle"
  sudo image/build.sh ${BUILD_ARGS:-}
  sudo image/make-bundle.sh
fi

if stage vuln; then
  echo "== vuln: known vulnerabilities against decisions.yaml"
  python3 vuln/check.py image/build/sbom.cdx.json --write-vex image/build/vex.cdx.json
fi

if stage system; then
  echo "== system: update the test device to $VERSION, run the acceptance tests"
  ci/update-device.sh image/build/fieldgate-$VERSION.raucb "$VERSION"
  mkdir -p image/build/evidence
  pytest -q tests/test_security.py --junitxml=image/build/evidence/test-report.xml
fi

if stage techfile; then
  echo "== techfile: technical documentation evidence for $VERSION"
  python3 compliance/techfile.py techfile
fi
echo "== pipeline passed ($STAGE)"
