#!/bin/zsh
# Scans the scanner benchmark's public targets (SB-D2) once, by hand.
#
# Usage: scan.sh WORK_DIR
# Writes raw reports to WORK_DIR/out and clones to WORK_DIR/repos. The raw
# reports hold local paths: trim them with trim.py (--root WORK_DIR/repos/NAME
# for a repository) before anything is committed. Images are pulled remotely
# (no Docker daemon) as linux/amd64 by both scanners, so Trivy and Grype scan
# the same image on any host. Digests and commits used on 2026-12-13 are in
# tests/fixtures/benchmark/README.md.
set -eu
B=$1
mkdir -p "$B/out" "$B/repos"
images=(
  juice-shop=bkimminich/juice-shop:v15.0.0
  webgoat=webgoat/webgoat:v2023.8
  webgoat2023=webgoat/webgoat:v2023.4
  dvwa=vulnerables/web-dvwa:latest
  python38=python:3.8-slim-buster
  node14=node:14-alpine
  ubuntu2004=ubuntu:20.04
  ubi8=registry.access.redhat.com/ubi8/ubi:8.4
)
repos=(
  juice-shop-src=https://github.com/juice-shop/juice-shop.git@v15.0.0
  nodegoat=https://github.com/OWASP/NodeGoat.git@master
  pygoat=https://github.com/adeyosemanputra/pygoat.git@master
)
for pair in $images; do
  name=${pair%%=*}; ref=${pair#*=}
  trivy image --quiet --image-src remote --platform linux/amd64 \
    --format json --output "$B/out/$name.trivy.json" "$ref"
  grype "registry:$ref" --platform linux/amd64 -q -o json \
    --file "$B/out/$name.grype.json"
done
for pair in $repos; do
  name=${pair%%=*}; rest=${pair#*=}; url=${rest%@*}; rev=${rest##*@}
  git clone -q --depth 1 --branch "$rev" "$url" "$B/repos/$name"
  git -C "$B/repos/$name" rev-parse HEAD > "$B/out/$name.commit"
  trivy fs --quiet --format json --output "$B/out/$name.trivy.json" \
    "$B/repos/$name"
  grype "dir:$B/repos/$name" -q -o json --file "$B/out/$name.grype.json"
  # OSV-Scanner exits 1 when it finds vulnerabilities.
  osv-scanner scan source -r --format json \
    --output-file "$B/out/$name.osv.json" "$B/repos/$name" || true
done
trivy --version | head -1
grype version | grep -E "^Version"
osv-scanner --version | head -1
