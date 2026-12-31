#!/bin/zsh
# Scans the public test targets in docs/test-targets.md, then ingests,
# evaluates and plans them with Patchtrain: one end-to-end trial.
#
# Usage: scan-targets.sh WORK_DIR [NAME...]
#
# NAME limits the trial to those targets (the names in the tables below and
# in docs/test-targets.md); with none, every target is scanned.
#
# SAFETY: the targets are exploitable on purpose. Scan only. This script
# never runs or builds them: images are read from the registry by digest
# (--image-src remote, registry:), so no Docker daemon is used, and sources
# are cloned and read, never built.
#
# Everything is written under WORK_DIR, which must be outside the
# repository: raw reports in out/, clones in repos/, and the database and
# plan.json at the top, with plan.brief.txt when the plan has packages to
# upgrade. Raw scan output never goes into the repository.
#
# Needs trivy, grype, git and patchtrain on PATH (PATCHTRAIN overrides the
# command). sync-feeds downloads the public feeds; see the getting-started
# guide for what it contacts.
set -eu
if (( $# < 1 )); then
  print -u2 "usage: scan-targets.sh WORK_DIR [NAME...]"
  exit 2
fi
W=${1:A}
shift
wanted=("$@")
here=${0:A:h}
repo=$(git -C "$here" rev-parse --show-toplevel)
if [[ $W == $repo || $W == $repo/* ]]; then
  print -u2 "WORK_DIR must be outside the repository: raw scans stay out"
  exit 2
fi
pt=(${=PATCHTRAIN:-patchtrain})
VULHUB=https://github.com/vulhub/vulhub.git
VULHUB_COMMIT=45b1db10b7d45f20013686aa8e5cdf03893eb72d

# name=image@digest
images=(
  deb9-openssh=vulhub/openssh@sha256:74d2d9c6f899aed40d9b3c50e6b0b0887a7275798a51f175d1577fe657cbac60
  deb9-bind=vulhub/bind@sha256:3fe40745b78ff793de643a0c54cd90707ba1f7b09a3f261642da571b0cbb7e33
  deb10-openssl=vulhub/openssl@sha256:8fce5df96b86941fead129769d61bc29e60dbc640a95c52907cbb67c1b7fee7e
  deb10-git=vulhub/git@sha256:682223bb062fb074ae5c62b028443352feae7df11c6ecff11db69f91332c6031
  deb11-couchdb=vulhub/couchdb@sha256:c8aa96ab45cac0f7d2d03052c3c8d2ac218f79813f527bbd139678c12765f8ae
  deb11-inetutils=vulhub/inetutils@sha256:88a405fea6ca82504d8345a0b6cab0cd2a7f446458249c80fee79519e71d835c
  ubu2004-redis=vulhub/redis@sha256:495ae9193570b0104163be0533a506479d1bf6df97cde0e74551ea0f94a6383f
  alp34-zabbix=vulhub/zabbix@sha256:77a0dc6f151ddeefefba98660869d9541329d81163d86d0b062eddd0f2507d52
  alp35-postgres=vulhub/postgres@sha256:66c0bb2ba0398c311bcca0d6b9373c396decbb4eb6286435659b15ec334b4315
  alp37-gitea=vulhub/gitea@sha256:1cf5283b8139c72ac6775602a77e7d61e5f2efa82e085f2734b9f3b3f9388700
  jsc=joychou/jsc@sha256:14a8bc44b6d1b86af69410dda33a32581b8e5e6ef3741e9bb104418444486c87
  oauth2=vulhub/spring-security-oauth2@sha256:f4841c02e28129537bad08ab430c4f418508e575bd100ac8e6aeb98c54f82f4f
  messaging=vulhub/spring-messaging@sha256:4fefd8c399958f2e77d733a6759e1e55483b8b778d6fac88796dd96ffe67153e
  fastjson=vulhub/fastjson@sha256:4e61ce0bcf003d736b11e94fd9204b05e00827c021b6c09a3de9340856e4f158
  shiro=vulhub/shiro@sha256:c50c10d08a34a6e4cc2961722f08abbc74aa625887cb16b13bba5a07bca5bbd9
)
# name=url@commit=folder holding pom.xml, within the clone
sources=(
  src-jsc=https://github.com/JoyChou93/java-sec-code.git@4711f4e186258c6e0dd5c3863e7c9592e7e9026a=.
  src-petclinic=https://github.com/spring-projects/spring-petclinic.git@c36452a2c34443ae26b4ecbba4f149906af14717=.
)
# name=folder in Vulhub at VULHUB_COMMIT=folder holding pom.xml, within it
vulhub_sources=(
  src-oauth2=base/spring/spring-security-oauth2/2.0.8=src
  src-messaging=base/spring/spring-messaging/5.0.4=.
  src-fastjson=base/fastjson/1.2.24=.
  src-shiro=base/shiro/1.2.4=code
)

chosen() {
  (( ${#wanted} == 0 )) || (( ${wanted[(Ie)$1]} ))
}

known=(${images%%=*} ${sources%%=*} ${vulhub_sources%%=*})
unknown=(${wanted:|known})
if (( ${#unknown} )); then
  print -u2 "unknown target: ${unknown[*]} (see docs/test-targets.md)"
  exit 2
fi

mkdir -p "$W/out" "$W/repos"
db=$W/trial.duckdb
"${pt[@]}" --db "$db" init-db >/dev/null
ingested=0

for pair in $images; do
  name=${pair%%=*}; ref=${pair#*=}
  chosen "$name" || continue
  print "image $name"
  trivy image --quiet --image-src remote --platform linux/amd64 \
    --format json --output "$W/out/$name.trivy.json" "$ref"
  grype "registry:$ref" --platform linux/amd64 -q -o json \
    --file "$W/out/$name.grype.json"
  "${pt[@]}" --db "$db" ingest "$W/out/$name.trivy.json" >/dev/null
  ingested=$((ingested + 1))
done

# Clones one commit, without history; $3 limits the checkout to a folder.
clone_at() {
  local url=$1 commit=$2 dir=$3 only=${4:-}
  if [[ ! -d $dir/.git ]]; then
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
  fi
  if [[ -n $only ]]; then
    git -C "$dir" sparse-checkout set "$only"
  fi
  git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$commit"
  git -C "$dir" checkout -q --detach FETCH_HEAD
}

# Scans a source folder (Maven Central refuses many parent-POM look-ups, so
# Trivy reads offline) and ingests it with its pom.xml.
scan_source() {
  local name=$1 dir=$2
  print "source $name"
  trivy fs --quiet --offline-scan --format json \
    --output "$W/out/$name.trivy.json" "$dir"
  "${pt[@]}" --db "$db" ingest "$W/out/$name.trivy.json" \
    --build-file "$dir/pom.xml" >/dev/null
  ingested=$((ingested + 1))
}

for entry in $sources; do
  name=${entry%%=*}; rest=${entry#*=}
  url=${rest%%@*}; rest=${rest#*@}; commit=${rest%%=*}; pom=${rest#*=}
  chosen "$name" || continue
  clone_at "$url" "$commit" "$W/repos/$name"
  scan_source "$name" "$W/repos/$name/$pom"
done

for entry in $vulhub_sources; do
  name=${entry%%=*}; rest=${entry#*=}; folder=${rest%%=*}; pom=${rest#*=}
  chosen "$name" || continue
  clone_at "$VULHUB" "$VULHUB_COMMIT" "$W/repos/vulhub" "$folder"
  scan_source "$name" "$W/repos/vulhub/$folder/$pom"
done

# A sync that stops part way keeps what it received, and running it again
# continues it; a feed host can be briefly unavailable.
for attempt in 1 2 3; do
  "${pt[@]}" --db "$db" sync-feeds && break
  (( attempt < 3 )) || exit 1
  print -u2 "sync-feeds stopped; trying again in 60 seconds"
  sleep 60
done
"${pt[@]}" --db "$db" evaluate
"${pt[@]}" --db "$db" plan --output "$W/plan.json" --emit brief --force
trivy --version | head -1
grype version | grep -E "^Version"
