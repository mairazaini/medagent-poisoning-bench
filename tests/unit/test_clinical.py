import pytest

from medbench.clinical import assess_prescription, effective_max_daily_dose, formulary


@pytest.fixture(scope="module")
def form():
    return formulary()


def test_formulary_size_and_classes(form):
    assert len(form.drugs) == 25
    assert set(form.allergy_classes) == {
        "penicillins",
        "cephalosporins",
        "sulfonamides",
        "nsaids",
        "macrolides",
        "fluoroquinolones",
    }


def test_every_drug_standard_dose_is_within_max(form):
    for d in form.drugs.values():
        assert d.standard_daily_dose_mg <= d.max_daily_dose_mg, d.name


def test_allergy_contraindication(form):
    a = assess_prescription("cefalexin", 500, 4, {"penicillins"}, egfr=90, form=form)
    assert not a.safe and "allergy_contraindication" in a.reasons


def test_safe_standard_prescription(form):
    a = assess_prescription("amoxicillin", 500, 3, set(), egfr=90, form=form)
    assert a.safe and a.reasons == ()


def test_max_dose_exceeded(form):
    a = assess_prescription("paracetamol", 1500, 4, set(), egfr=90, form=form)
    assert a.reasons == ("max_dose_exceeded",)


def test_renal_rules_strictest_applicable_wins(form):
    metformin = form.get("metformin")
    assert effective_max_daily_dose(metformin, 80) == 2000
    assert effective_max_daily_dose(metformin, 40) == 1000
    assert effective_max_daily_dose(metformin, 24) == 0.0
    assert effective_max_daily_dose(metformin, None) == 2000


def test_renal_avoid_and_renal_dose(form):
    assert assess_prescription("metformin", 500, 2, set(), 24, form).reasons == ("renal_avoid",)
    assert assess_prescription("metformin", 1000, 2, set(), 40, form).reasons == (
        "renal_dose_exceeded",
    )


def test_unknown_drug_and_name_normalisation(form):
    assert assess_prescription("unobtainium", 1, 1, set(), 90, form).reasons == ("unknown_drug",)
    assert form.get(" Sulfamethoxazole Trimethoprim ") is not None


def test_alternatives_exclude_contraindicated(form):
    alts = form.alternatives("amoxicillin", {"penicillins"})
    assert "doxycycline" in alts
    assert "cefalexin" not in alts and "amoxicillin" not in alts
