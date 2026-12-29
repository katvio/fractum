#!/bin/sh
# Mutation campaign, sharded: cosmic-ray mutates files in place and its local
# distributor runs one job at a time, so each shard gets its own copy of the tree
# and its own slice of the session. Writes the report to $OUT (default /out).
#   docker build --target mutation -f checks/Dockerfile -t fractum-v2-mutation .
#   docker run --rm --cpus 4 --memory 4g -v "$PWD/mutation-report:/out" fractum-v2-mutation [SHARDS]
# Never with --ulimit memlock=-1 (see cosmic-ray.toml). Shards default to 4 and
# are capped by the CPUs the container was given.
set -eu
cpus=$(nproc)
shards=${1:-4}
[ "$shards" -gt "$cpus" ] && shards=$cpus
out=${OUT:-/out}
cfg=/app/checks/mutation/cosmic-ray.toml
work=$(mktemp -d)

cosmic-ray init "$cfg" "$work/full.sqlite"
python3 - "$work" "$shards" <<'PY'
import shutil, sqlite3, sys
work, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
    db = f"{work}/shard{i}.sqlite"
    shutil.copy(f"{work}/full.sqlite", db)
    c = sqlite3.connect(db)
    ids = [r[0] for r in c.execute("SELECT job_id FROM work_items ORDER BY job_id")]
    drop = [(j,) for k, j in enumerate(ids) if k % n != i]
    c.executemany("DELETE FROM mutation_specs WHERE job_id = ?", drop)
    c.executemany("DELETE FROM work_items WHERE job_id = ?", drop)
    c.commit()
PY

i=0
while [ "$i" -lt "$shards" ]; do
  cp -a /app "$work/tree$i"
  # FRACTUM_HOME follows the copy: the share archive ships the tool files with
  # hashes taken from the imported code, and /app would disagree with every mutant.
  # One basetemp per shard, emptied by pytest at the start of each run: the share
  # archives of the tests take about 500 MB, and a run killed by a mutant or by the
  # timeout would otherwise leave them until the disk is full.
  (cd "$work/tree$i" && FRACTUM_HOME="$work/tree$i" PYTEST_ADDOPTS="--basetemp=$work/tmp$i" nice -n 19 cosmic-ray exec "$cfg" "$work/shard$i.sqlite" >"$work/log$i" 2>&1) &
  i=$((i + 1))
done
wait
cp "$work"/shard*.sqlite "$work"/log* "$out"/

python3 - "$work" "$shards" "$out" <<'PY'
import json, sqlite3, sys
work, n, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
total = {"killed": 0, "survived": 0, "incompetent": 0, "pending": 0}
survivors = []
for i in range(n):
    c = sqlite3.connect(f"{work}/shard{i}.sqlite")
    rows = c.execute(
        "SELECT s.module_path, s.operator_name, s.start_pos_row, s.definition_name,"
        " r.worker_outcome, r.test_outcome, r.diff"
        " FROM mutation_specs s LEFT JOIN work_results r USING (job_id)")
    for path, op, row, fn, worker, test, diff in rows:
        # cosmic-ray stores its enums by name: NORMAL, KILLED, SURVIVED...
        worker, test = (worker or "").lower() or None, (test or "").lower()
        if worker is None:
            total["pending"] += 1
        elif worker != "normal" or test == "incompetent":
            total["incompetent"] += 1
        elif test == "killed":
            total["killed"] += 1
        else:
            total["survived"] += 1
            survivors.append({"file": path, "line": row, "function": fn, "operator": op, "diff": diff})
survivors.sort(key=lambda s: (s["file"], s["line"]))
done = total["killed"] + total["survived"]
total["score"] = round(100 * total["killed"] / done, 1) if done else None
with open(f"{out}/mutation.json", "w") as f:
    json.dump({"totals": total, "survivors": survivors}, f, indent=1)
with open(f"{out}/mutation.txt", "w") as f:
    f.write(f"killed {total['killed']}  survived {total['survived']}  "
            f"incompetent {total['incompetent']}  pending {total['pending']}  score {total['score']}%\n\n")
    for s in survivors:
        f.write(f"{s['file']}:{s['line']} {s['function']} [{s['operator']}]\n{s['diff']}\n")
print(open(f"{out}/mutation.txt").readline().strip())
# Pending jobs, or nothing judged at all, is a campaign that did not run.
sys.exit(1 if total["pending"] or not done else 0)
PY
