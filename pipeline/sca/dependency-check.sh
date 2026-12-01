#!/usr/bin/env bash

if [ ! -s app/requirements.txt ]; then
  echo "Нет requirements, надо запустить скрипт из корня лабораторной 0_0" >&2
  exit 1
fi

dependency-check \
  --project lab09-app \
  --scan app/ \
  --enableExperimental \
  --data "$HOME/.cache/appsec-lab07/dependency-check-13.0.0" \
  --noupdate \
  --format JSON \
  --out pipeline/sca/ \
  --failOnCVSS 9
