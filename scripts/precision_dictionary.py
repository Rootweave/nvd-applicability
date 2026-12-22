"""Precision and recall of nvd_applicability.version_key against NVD's own range expansions, with the CPE dictionary
as candidates, without the snapshot filter of precision_dated.py. Inputs in DIR: dictionary.txt (one non-deprecated
cpeName per line) and ranged.jsonl (ranged match criteria with NVD's match list).
"""

import collections
import json
import multiprocessing
import sys

DIR = sys.argv[1] if len(sys.argv) > 1 else "."


def split_fs(name: str) -> list[str]:
    out, cur, i = [], [], 0
    while i < len(name):
        c = name[i]
        if c == "\\" and i + 1 < len(name):
            cur.append(name[i : i + 2])
            i += 2
            continue
        if c == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


from nvd_applicability import version_key  # noqa: E402  (the comparator under test)


def in_range(k: tuple, m: dict, keys: dict) -> bool:
    if "versionStartIncluding" in m and k < keys["versionStartIncluding"]:
        return False
    if "versionStartExcluding" in m and k <= keys["versionStartExcluding"]:
        return False
    if "versionEndIncluding" in m and k > keys["versionEndIncluding"]:
        return False
    if "versionEndExcluding" in m and k >= keys["versionEndExcluding"]:
        return False
    return True


def load_dictionary() -> dict:
    index = collections.defaultdict(list)
    with open(f"{DIR}/dictionary.txt") as f:
        for line in f:
            name = line.rstrip("\n")
            fields = split_fs(name)
            index[(fields[2], fields[3], fields[4])].append((name, fields))
    return index


INDEX: dict = {}


def init() -> None:
    global INDEX
    INDEX = load_dictionary()


def other_fields_match(criteria: list[str], fields: list[str]) -> bool:
    for c, f in zip(criteria[6:], fields[6:], strict=False):
        if c == "*" or c.lower() == f.lower():
            continue
        if "*" in c.replace("\\*", "") or "?" in c.replace("\\?", ""):
            import cpe_nistir  # wildcards in other attributes are rare

            return cpe_nistir.is_superset(":".join(criteria[:5] + ["*"] + criteria[6:]), ":".join(fields))
        return False
    return True


def work(lines: list[str]) -> tuple:
    tp = fp = fn = tn = 0
    examples = []
    for line in lines:
        m = json.loads(line)
        criteria = split_fs(m["criteria"])
        listed = set(m["matches"])
        keys = {b: version_key(m[b]) for b in m if b.startswith("version")}
        for name, fields in INDEX.get((criteria[2], criteria[3], criteria[4]), ()):
            v = fields[5]
            if v in ("*", "-") or not other_fields_match(criteria, fields):
                continue
            ours = in_range(version_key(v), m, keys)
            truth = name in listed
            if ours and truth:
                tp += 1
            elif truth:
                fn += 1
            elif ours:
                fp += 1
            else:
                tn += 1
            if ours != truth and len(examples) < 3:
                examples.append((("FP" if ours else "FN"), criteria[3] + ":" + criteria[4], v, {b: m[b] for b in keys}))
    return tp, fp, fn, tn, examples


if __name__ == "__main__":
    with open(f"{DIR}/ranged.jsonl") as f:
        lines = [line for line in f if '"matches": []' not in line]
    chunks = [lines[i : i + 500] for i in range(0, len(lines), 500)]
    totals = [0, 0, 0, 0]
    examples = []
    with multiprocessing.Pool(8, initializer=init) as pool:
        for tp, fp, fn, tn, ex in pool.imap_unordered(work, chunks):
            for i, x in enumerate((tp, fp, fn, tn)):
                totals[i] += x
            examples += ex
    tp, fp, fn, tn = totals
    print(f"{len(lines)} ranged criteria with matches; tp {tp} fp {fp} fn {fn} tn {tn}")
    print(
        f"precision {100 * tp / (tp + fp):.4f}%  recall {100 * tp / (tp + fn):.4f}%  "
        f"agreement {100 * (tp + tn) / (tp + fp + fn + tn):.4f}%"
    )
    with open(f"{DIR}/misses.json", "w") as f:
        json.dump(examples, f)
