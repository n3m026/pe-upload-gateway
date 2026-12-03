"""Evasion resistance under functionality-preserving PE edits (feature-space simulation).

    python scripts/eval_adversarial.py      # writes reports/adversarial_eval.{md,json}

No binaries are modified: the dataset ships features, not malware. Each edit below is
one an attacker can make to a PE without changing what it does, and we recompute its
exact effect on the 54 features for every hold-out *malware* row, then re-run the
deployed model + drift flags + policy:

  overlay        append bytes after the last section (loader never maps them)
  header_versions set linker/image version fields (ignored by the loader) to the most
                 common benign values in the training split
  add_section    append an unreferenced section of benign-median size and entropy
  add_imports    import extra, never-called functions until ImportsNb reaches the benign median
  add_resources  add version info + benign-median resources (icons, manifests)
  combined       all of the above

"Evaded" = the deployed policy would ALLOW a malware file it did not ALLOW before.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from pegate.features import FEATURE_COLUMNS, TARGET
from pegate.ml import artifact, drift
from pegate.ml.dataset import DEFAULT_DATASET, clean, holdout_split, load_raw
from pegate.policy import ALLOW, MANUAL_REVIEW, QUARANTINE, Policy

VERSION_FIELDS = ("MajorLinkerVersion", "MinorLinkerVersion", "MajorImageVersion", "MinorImageVersion")


def benign_reference(train: pd.DataFrame) -> dict:
    b = train[train[TARGET] == 0]
    joint = b.groupby(list(VERSION_FIELDS)).size().idxmax()  # most common real combination
    return {
        "versions": dict(zip(VERSION_FIELDS, map(float, joint))),
        "section_raw": float(b["SectionsMeanRawsize"].median()),
        "section_entropy": float(b["SectionsMeanEntropy"].median()),
        "imports": float(b["ImportsNb"].median()),
        "import_dlls": float(b["ImportsNbDLL"].median()),
        "resources": float(b["ResourcesNb"].median()),
        "resource_size": float(b["ResourcesMeanSize"].median()),
        "resource_entropy": float(b["ResourcesMeanEntropy"].median()),
        "version_info": float(b.loc[b["VersionInformationSize"] > 0, "VersionInformationSize"].mode().iloc[0]),
    }


def _add_items(df, n, stats, value, k):
    """Add k items of `value` to a (mean, min, max) group over n existing items; rows with k == 0 keep theirs."""
    mean, lo, hi = (df[c].to_numpy() for c in stats)
    n, k = np.asarray(n, dtype=float), np.broadcast_to(np.asarray(k, dtype=float), mean.shape)
    add = k > 0
    df[stats[0]] = np.where(add, (mean * n + value * k) / np.maximum(n + k, 1), mean)
    df[stats[1]] = np.where(add, np.where(n > 0, np.minimum(lo, value), value), lo)
    df[stats[2]] = np.where(add, np.where(n > 0, np.maximum(hi, value), value), hi)


def overlay(df, ref):
    return df.copy()  # none of the 54 features sees bytes past the last section


def header_versions(df, ref):
    out = df.copy()
    for c, v in ref["versions"].items():
        out[c] = v
    return out


def add_section(df, ref):
    out = df.copy()
    raw, ent, n = ref["section_raw"], ref["section_entropy"], df["SectionsNb"]
    _add_items(out, n, ("SectionsMeanEntropy", "SectionsMinEntropy", "SectionsMaxEntropy"), ent, 1)
    _add_items(out, n, ("SectionsMeanRawsize", "SectionsMinRawsize", "SectionMaxRawsize"), raw, 1)
    _add_items(out, n, ("SectionsMeanVirtualsize", "SectionsMinVirtualsize", "SectionMaxVirtualsize"), raw, 1)
    out["SectionsNb"] = n + 1
    align = out["SectionAlignment"].where(out["SectionAlignment"] > 0, 4096)
    out["SizeOfImage"] += np.ceil(raw / align) * align
    out["SizeOfInitializedData"] += raw
    return out


def add_imports(df, ref):
    out = df.copy()
    out["ImportsNb"] = np.maximum(out["ImportsNb"], ref["imports"])
    out["ImportsNbDLL"] = np.maximum(out["ImportsNbDLL"], ref["import_dlls"])
    return out


def add_resources(df, ref):
    out = df.copy()
    n = df["ResourcesNb"]
    k = np.maximum(ref["resources"] - n, 0)
    _add_items(out, n, ("ResourcesMeanEntropy", "ResourcesMinEntropy", "ResourcesMaxEntropy"),
               ref["resource_entropy"], k)
    _add_items(out, n, ("ResourcesMeanSize", "ResourcesMinSize", "ResourcesMaxSize"), ref["resource_size"], k)
    out["ResourcesNb"] = n + k
    out["VersionInformationSize"] = np.maximum(out["VersionInformationSize"], ref["version_info"])
    return out


def combined(df, ref):
    for edit in (header_versions, add_section, add_imports, add_resources):
        df = edit(df, ref)
    return df


EDITS = {f.__name__: f for f in (overlay, header_versions, add_section, add_imports, add_resources, combined)}


def verdicts(model, stats, X: pd.DataFrame, policy: Policy) -> tuple[np.ndarray, np.ndarray]:
    p = model.predict_proba(X[list(FEATURE_COLUMNS)])[:, 1]
    drifted = np.array([bool(drift.flags(r, stats)) for r in X[list(FEATURE_COLUMNS)].to_dict("records")])
    return np.array([policy.decide(pi, d) for pi, d in zip(p, drifted)]), p


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", type=Path, default=DEFAULT_DATASET)
    ap.add_argument("--models-dir", type=Path, default=Path("models"))
    ap.add_argument("--reports-dir", type=Path, default=Path("reports"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args(argv)

    df, _ = clean(load_raw(args.data))
    train_idx, test_idx = holdout_split(df, args.seed)
    ref = benign_reference(df.iloc[train_idx])
    model, manifest = artifact.load(args.models_dir)
    stats = drift.load_stats(args.models_dir, manifest)
    policy = Policy()
    malware = df.iloc[test_idx]
    malware = malware[malware[TARGET] == 1][list(FEATURE_COLUMNS)].astype("float64").reset_index(drop=True)

    base_v, base_p = verdicts(model, stats, malware, policy)
    rows = []
    for name, edit in EDITS.items():
        v, p = verdicts(model, stats, edit(malware, ref), policy)
        rows.append({
            "edit": name,
            "allow": float((v == ALLOW).mean()), "manual_review": float((v == MANUAL_REVIEW).mean()),
            "quarantine": float((v == QUARANTINE).mean()),
            "evaded": float(((v == ALLOW) & (base_v != ALLOW)).mean()),
            "left_quarantine": float(((v != QUARANTINE) & (base_v == QUARANTINE)).mean()),
            "mean_delta_p": float((p - base_p).mean()),
        })
        print(f"{name:16s} evaded {rows[-1]['evaded']:.2%}  left QUARANTINE {rows[-1]['left_quarantine']:.2%}")

    report = {"model_sha256": manifest["sha256"], "malware_rows": len(malware), "policy": vars(policy),
              "benign_reference": ref, "baseline": {k: float((base_v == k).mean()) for k in (ALLOW, MANUAL_REVIEW,
                                                                                               QUARANTINE)},
              "edits": rows}
    args.reports_dir.mkdir(exist_ok=True)
    (args.reports_dir / "adversarial_eval.json").write_text(json.dumps(report, indent=2))
    b = report["baseline"]
    lines = [
        "# Adversarial evaluation (generated by `python scripts/eval_adversarial.py`)",
        "",
        f"Deployed model `{manifest['sha256'][:12]}`, policy review {policy.review_threshold} / quarantine "
        f"{policy.quarantine_threshold}, drift flags on. {len(malware):,} hold-out **malware** rows.",
        "Feature-space simulation of functionality-preserving edits: no binary was modified, each edit's",
        "effect on the 54 features is recomputed exactly. Benign reference values come from the training split.",
        "",
        f"Baseline: ALLOW {b[ALLOW]:.2%} · MANUAL_REVIEW {b[MANUAL_REVIEW]:.2%} · QUARANTINE {b[QUARANTINE]:.2%}",
        "",
        "| Edit | ALLOW | MANUAL_REVIEW | QUARANTINE | Evaded (newly ALLOW) | Left QUARANTINE | Mean Δp |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| `{r['edit']}` | {r['allow']:.2%} | {r['manual_review']:.2%} | {r['quarantine']:.2%} "
                     f"| **{r['evaded']:.2%}** | {r['left_quarantine']:.2%} | {r['mean_delta_p']:+.4f} |")
    (args.reports_dir / "adversarial_eval.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
