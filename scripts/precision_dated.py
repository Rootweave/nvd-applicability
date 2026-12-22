"""Like precision_dictionary.py, but only counts dictionary names that existed when NVD last computed a criterion's
match list (name created <= the criterion's cpeLastModified): NVD's lists are snapshots. Also reports how many of
the comparator's in-range names NVD does not list because they are newer than the snapshot.
Usage: python3 -I precision_dated.py DIR   (DIR has dictionary_dated.tsv and ranged_dated.jsonl)"""

import collections
import json
import multiprocessing
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])
sys.argv += ["."] if len(sys.argv) < 2 else []
from precision_dictionary import in_range, other_fields_match, split_fs, version_key  # noqa: E402

DIR = sys.argv[1]
INDEX = {}


def init():
    global INDEX
    INDEX = collections.defaultdict(list)
    for line in open(f"{DIR}/dictionary_dated.tsv"):
        name, created = line.rstrip("\n").split("\t")
        f = split_fs(name)
        INDEX[(f[2], f[3], f[4])].append((name, f, created))


def work(lines):
    c = collections.Counter()
    ex = []
    for line in lines:
        m = json.loads(line)
        crit = split_fs(m["criteria"])
        listed = set(m["matches"])
        keys = {b: version_key(m[b]) for b in m if b.startswith("version")}
        if "cpeLastModified" not in m:
            c["criteria_without_cpeLastModified"] += 1
            continue
        c["criteria_used"] += 1
        snapshot = m["cpeLastModified"]
        for name, f, created in INDEX.get((crit[2], crit[3], crit[4]), ()):
            v = f[5]
            if not other_fields_match(crit, f):
                continue
            truth = name in listed
            if v == "*":  # ANY: inside no range for nvd_applicability; counted apart
                c["any_version_" + ("listed" if truth else "not_listed")] += 1
                continue
            # NA ("-") is the lowest version (version_key("") == ()), as in nvd_applicability.
            ours = in_range(version_key("" if v == "-" else v), m, keys)
            if created > snapshot:
                c["newer_" + ("in" if ours else "out") + ("_listed" if truth else "")] += 1
                continue
            c[("tp" if truth else "fp") if ours else ("fn" if truth else "tn")] += 1
            if ours != truth and len(ex) < 2:
                ex.append(("FP" if ours else "FN", crit[3] + ":" + crit[4], v, {b: m[b] for b in keys}))
    return c, ex


if __name__ == "__main__":

    def chunks():
        batch = []
        with open(f"{DIR}/ranged_dated.jsonl") as f:
            for line in f:
                batch.append(line)
                if len(batch) == 500:
                    yield batch
                    batch = []
        if batch:
            yield batch

    total = collections.Counter()
    examples = []
    with multiprocessing.Pool(4, initializer=init) as pool:
        for c, ex in pool.imap_unordered(work, chunks(), chunksize=1):
            total += c
            examples += ex
    tp, fp, fn, tn = (total[k] for k in ("tp", "fp", "fn", "tn"))
    print(dict(total))
    print(
        f"names that existed at the snapshot: precision {100 * tp / (tp + fp):.4f}%  "
        f"recall {100 * tp / (tp + fn):.4f}%  "
        f"agreement {100 * (tp + tn) / (tp + fp + fn + tn):.4f}%  ({tp + fp + fn + tn} decisions)"
    )
    json.dump(examples, open(f"{DIR}/misses_dated.json", "w"))
