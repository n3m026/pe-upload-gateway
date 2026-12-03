"""The simulated edits must change features exactly as the byte edit would."""

import numpy as np
import pandas as pd
import pytest

from pegate.features import FEATURE_COLUMNS
from pegate.ml import adversarial

REF = {"versions": {"MajorLinkerVersion": 9.0, "MinorLinkerVersion": 0.0, "MajorImageVersion": 6.0,
                    "MinorImageVersion": 1.0},
       "section_raw": 4096.0, "section_entropy": 4.0, "imports": 100.0, "import_dlls": 6.0,
       "resources": 5.0, "resource_size": 1000.0, "resource_entropy": 3.0, "version_info": 16.0}


def frame(**over):
    row = dict.fromkeys(FEATURE_COLUMNS, 0.0) | {"SectionAlignment": 4096.0, "SectionsNb": 2.0,
                                                 "SectionsMeanEntropy": 7.0, "SectionsMinEntropy": 6.5,
                                                 "SectionsMaxEntropy": 7.5, "SectionsMeanRawsize": 1000.0,
                                                 "SectionsMinRawsize": 500.0, "SectionMaxRawsize": 1500.0,
                                                 "ImportsNb": 3.0, "ImportsNbDLL": 1.0} | over
    return pd.DataFrame([row])


def test_overlay_changes_no_feature():
    df = frame()
    assert adversarial.overlay(df, REF).equals(df)


def test_add_section_recomputes_stats_exactly():
    out = adversarial.add_section(frame(), REF).iloc[0]
    assert out["SectionsNb"] == 3
    assert out["SectionsMeanEntropy"] == pytest.approx((7.0 * 2 + 4.0) / 3)
    assert (out["SectionsMinEntropy"], out["SectionsMaxEntropy"]) == (4.0, 7.5)
    assert (out["SectionsMinRawsize"], out["SectionMaxRawsize"]) == (500.0, 4096.0)
    assert out["SizeOfImage"] == 4096 and out["SizeOfInitializedData"] == 4096


def test_add_resources_only_tops_up_and_from_zero():
    out = adversarial.add_resources(frame(), REF).iloc[0]
    assert out["ResourcesNb"] == 5 and out["ResourcesMinSize"] == out["ResourcesMaxSize"] == 1000
    rich = frame(ResourcesNb=9.0, ResourcesMeanSize=50.0, ResourcesMinSize=10.0, ResourcesMaxSize=90.0)
    assert adversarial.add_resources(rich, REF)[["ResourcesNb", "ResourcesMinSize", "ResourcesMaxSize"]] \
        .iloc[0].tolist() == [9.0, 10.0, 90.0]  # already above the benign median: untouched


def test_edits_never_remove_imports_or_mutate_input():
    df = frame(ImportsNb=500.0)
    out = adversarial.combined(df, REF)
    assert out["ImportsNb"].item() == 500 and df["SectionsNb"].item() == 2
    assert not np.isnan(out[list(FEATURE_COLUMNS)].to_numpy()).any()
