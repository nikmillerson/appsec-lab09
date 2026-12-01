#!/usr/bin/env bash
set -e

if [ ! -r pipeline/dast/zap-baseline.conf ]; then
  echo "Не найден конфигушка pipeline/dast/zap-baseline.conf" >&2
  exit 1
fi

mkdir -p pipeline/dast/reports

docker run --rm --network lab09-net \
  -v "$PWD/pipeline/dast:/zap/wrk:rw" \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
  -t http://vulnerable-app:8080/ \
  -c zap-baseline.conf \
  -J reports/zap-report.json \
  -r reports/zap-report.html \
  -I
