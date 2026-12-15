#!/bin/sh
# Flow::Meter against a CICFlowMeter on one capture, per feature (vs-cic.sql).
#
#   compare/vs-cic.sh CAPTURE OUTDIR [FLOWMETER_IMAGE [CIC_IMAGE]]
#
# FLOWMETER_IMAGE: this repository's Dockerfile (default localhost/flowmeter:0.3.1).
# CIC_IMAGE: Huang et al.'s CICFlowMeter fork with the flowlint-repro patches, H+ in the
# flowlint paper (default localhost/cic-hh:59fe291-v6c, built from
# https://github.com/ouspg/flowlint-repro extractors/huang/Containerfile.v6c).
# Needs podman, gzip and DuckDB (the duckdb command, or Python with the duckdb module).
# Writes to OUTDIR: conn.log.gz and flowmeter.log.gz (Zeek), cic.csv.gz (CICFlowMeter),
# inputs.txt (capture SHA-256, image ids) and vs-cic.txt (the comparison).
# CIC_HEAP sets the Java heap (default 16g).
set -eu
[ $# -ge 2 ] || { sed -n '2,15p' "$0"; exit 2; }
cap=$(realpath "$1"); out=$(mkdir -p "$2" && realpath "$2")
fm=${3:-localhost/flowmeter:0.3.1}; cic=${4:-localhost/cic-hh:59fe291-v6c}
here=$(dirname "$(realpath "$0")")
name=$(basename "$cap")

{
  echo "capture  $name sha256 $(sha256sum "$cap" | cut -d' ' -f1)"
  echo "flowmeter $fm $(podman image inspect "$fm" --format '{{.Id}}')"
  echo "  $(podman run --rm --entrypoint zeek "$fm" -N Flow::Meter)"
  echo "cic      $cic $(podman image inspect "$cic" --format '{{.Id}}')"
} > "$out/inputs.txt"
cat "$out/inputs.txt"

# Flow::Meter, default settings, as the README runs it.
podman run -i --rm --userns=keep-id --user "$(id -u):$(id -g)" \
  --network=none --cap-drop=all --security-opt=no-new-privileges --read-only \
  -v "$out":/o:z "$fm" -C -r - Flow::Meter LogAscii::use_json=T < "$cap"
gzip -f "$out/conn.log" "$out/flowmeter.log"

# CICFlowMeter: start times as epoch microseconds, gzip output (flowlint-repro runs/earlier/v6c.sh).
d=$(mktemp -d "$out/cic.XXXXXX")
podman run --rm --network=none -v "$(dirname "$cap")":/in:ro,z -v "$d":/o:z --entrypoint java "$cic" \
  -Xms"${CIC_HEAP:-16g}" -Xmx"${CIC_HEAP:-16g}" -XX:ParallelGCThreads=4 \
  -Dcic.gzip=true -Dcic.epochMicros=true -Dnio.ms=1610612736 -Dnio.mx=2147483648 \
  -Djava.library.path=/opt/cic -cp "/opt/cic/lib/*" cic.cs.unb.ca.ifm.Cmd "/in/$name" /o/ > "$out/cic.log" 2>&1
mv "$d"/*_Flow.csv.gz "$out/cic.csv.gz"; rmdir "$d"

cd "$out"
if command -v duckdb >/dev/null; then
  duckdb -c ".read $here/vs-cic.sql" > vs-cic.txt
else
  python3 -I - "$here/vs-cic.sql" > vs-cic.txt <<'EOF'
import sys, duckdb
con = duckdb.connect()
sql = "\n".join(l for l in open(sys.argv[1]).read().splitlines() if not l.strip().startswith("--"))
for st in sql.split(";"):
    body = st.strip()
    if body:
        r = con.sql(body)
        if r is not None:
            r.show(max_rows=1000, max_width=200)
EOF
fi
cat vs-cic.txt
