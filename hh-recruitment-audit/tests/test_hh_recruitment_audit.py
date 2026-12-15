from __future__ import annotations

import importlib.util
import json
import sys
from decimal import Decimal
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
EXAMPLES = SKILL_DIR / "examples"


def _load_ar():
    script_path = SKILL_DIR / "scripts" / "audit_recruitment.py"
    spec = importlib.util.spec_from_file_location("hh_audit_recruitment_mod", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["hh_audit_recruitment_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


ar = _load_ar()


def test_merge_overlapping_intervals_and_present_token() -> None:
    _, as_of_idx = ar.parse_as_of_month("2026-12")
    # 2022-01..2024-06 (30 mo) + 2023-01..2025-06 (30 mo) -> raw 60, merged 2022-01..2025-06 = 42 mo
    stints = ar.parse_work_intervals("2022-01..2024-06|2023-01..2025-06", as_of_idx)
    assert ar.total_months_from_intervals(stints) == 60
    merged = ar.merge_intervals(stints)
    assert ar.total_months_from_intervals(merged) == 42

    # Present / н.в. token
    stints_open = ar.parse_work_intervals("2026-01..н.в.", as_of_idx)
    assert ar.total_months_from_intervals(ar.merge_intervals(stints_open)) == 12


def test_normalize_phone_variants() -> None:
    assert ar.normalize_phone("8 (916) 440-11-22") == "+79164401122"
    assert ar.normalize_phone("+7 916 440 11 22") == "+79164401122"
    assert ar.normalize_phone("9164401122") == "+79164401122"
    assert ar.normalize_phone("") == ""


def test_full_example_audit_matches_expected_metrics(tmp_path: Path) -> None:
    out_dir = tmp_path / "out_hr"
    rc = ar.main(
        [
            "--responses",
            str(EXAMPLES / "responses.csv"),
            "--archive",
            str(EXAMPLES / "crm_candidates_archive.csv"),
            "--spend",
            str(EXAMPLES / "hr_channel_spend.csv"),
            "--required-skills",
            "битрикс24,b2b,холодные звонки",
            "--min-relevant-months",
            "12",
            "--max-salary",
            "130000",
            "--contact-open-cost",
            "95",
            "--as-of-month",
            "2026-12",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0

    report = json.loads((out_dir / "recruitment_audit.json").read_text(encoding="utf-8"))
    md_text = (out_dir / "recruitment_audit.md").read_text(encoding="utf-8")
    csv_text = (out_dir / "recruitment_candidates.csv").read_text(encoding="utf-8-sig")

    assert "\u2014" not in md_text
    assert "candidate_id;source;full_name" in csv_text

    s = report["summary"]
    assert s["total_candidates"] == 10
    assert s["hh_candidates"] == 8
    assert s["open_contact_count"] == 2
    assert s["review_count"] == 2
    assert s["skip_save_limit_count"] == 6
    assert s["saved_hh_contact_opens"] == 5
    assert s["saved_hh_budget_rub"] == "475.00"
    assert s["overlap_inflated_count"] == 1
    assert s["total_overlap_inflation_months"] == 18
    assert s["job_hoppers_count"] == 2
    assert s["crm_duplicates_count"] == 2
    assert s["batch_duplicates_count"] == 1
    assert s["total_hr_spend_rub"] == "176900.00"
    assert s["overall_cph_rub"] == "17690.00"
    assert s["overall_cost_per_probation_hire_rub"] == "25271.43"
    assert s["best_channel_by_probation_cph"] == "Авито Работа"

    by_id = {c["candidate_id"]: c for c in report["candidates"]}
    assert by_id["HH-101"]["verdict"] == "OPEN_CONTACT"
    assert by_id["HH-102"]["verdict"] == "REVIEW"
    assert by_id["HH-102"]["true_total_months"] == 42
    assert by_id["HH-102"]["raw_stint_months"] == 60
    assert by_id["HH-102"]["overlap_inflation_months"] == 18
    assert by_id["HH-103"]["verdict"] == "SKIP_SAVE_LIMIT"
    assert by_id["HH-103"]["is_job_hopper"] is True
    assert by_id["HH-104"]["duplicate_type"] == "crm_archive"
    assert by_id["HH-104"]["duplicate_of"] == "CRM-4012"
    assert by_id["HH-108"]["duplicate_type"] == "crm_archive"
    assert by_id["HH-108"]["duplicate_of"] == "CRM-4088"
    assert by_id["AV-201"]["duplicate_type"] == "cross_channel_batch"
    assert by_id["AV-201"]["duplicate_of"] == "HH-101"
    assert by_id["AV-202"]["verdict"] == "OPEN_CONTACT"


def test_name_city_fallback_dedup_and_strict_exit_code(tmp_path: Path) -> None:
    archive_csv = tmp_path / "arch.csv"
    archive_csv.write_text(
        "crm_id;full_name;city;phone;email;status\n"
        "CRM-9;Иванов Пётр;Казань;;;В базе\n",
        encoding="utf-8",
    )
    resp_csv = tmp_path / "resp.csv"
    resp_csv.write_text(
        "candidate_id;source;full_name;city;phone;email;vacancy;work_history;skills;salary_expectation;contact_opened\n"
        "HH-900;hh.ru;Иванов Петр;Казань;;;Менеджер;2022-01..2025-12;Битрикс24;90000;no\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_strict"
    rc = ar.main(
        [
            "--responses",
            str(resp_csv),
            "--archive",
            str(archive_csv),
            "--required-skills",
            "Битрикс24",
            "--out-dir",
            str(out_dir),
            "--strict",
        ]
    )
    assert rc == 2
    rep = json.loads((out_dir / "recruitment_audit.json").read_text(encoding="utf-8"))
    cand = rep["candidates"][0]
    assert cand["duplicate_type"] == "crm_archive"
    assert cand["duplicate_of"] == "CRM-9"
    assert cand["verdict"] == "SKIP_SAVE_LIMIT"
    assert cand["saves_hh_contact_open"] is True
    assert Decimal(rep["summary"]["saved_hh_budget_rub"]) == Decimal("95.00")


def test_csv_formula_injection_is_neutralized(tmp_path: Path) -> None:
    resp_csv = tmp_path / "resp_inj.csv"
    resp_csv.write_text(
        "candidate_id;source;full_name;city;phone;email;vacancy;work_history;skills;salary_expectation;contact_opened\n"
        "HH-1;hh.ru;=CMD|' /C calc'!A0;Москва;;;Sales;2020-01..2024-12;B2B;100000;no\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_inj"
    assert ar.main(["--responses", str(resp_csv), "--out-dir", str(out_dir)]) == 0
    csv_text = (out_dir / "recruitment_candidates.csv").read_text(encoding="utf-8-sig")
    assert "'=CMD|" in csv_text


def test_dash_and_text_salary_placeholders_and_cli_contract(tmp_path: Path) -> None:
    for token in ("-", "\u2014", "\u2013", "--"):
        assert ar.parse_decimal(token, default_zero=True) == Decimal("0.00")
    for salary_token in ("не указана", "по договоренности", "По договорённости", "n/a", "N/A", "\u2014", "\u2013", "-"):
        assert ar.parse_salary_expectation(salary_token) is None

    resp_csv = tmp_path / "resp_salary.csv"
    resp_csv.write_text(
        "candidate_id;source;full_name;city;phone;email;vacancy;work_history;skills;salary_expectation;contact_opened\n"
        "HH-1;hh.ru;Иванов Иван;Москва;+79991112233;a@b.ru;Sales;2021-01..2025-12;B2B;не указана;no\n"
        "HH-2;hh.ru;Петров Петр;Москва;+79991112234;c@b.ru;Sales;2021-01..2025-12;B2B;по договоренности;no\n"
        "HH-3;hh.ru;Сидоров Сидор;Москва;+79991112235;d@b.ru;Sales;2021-01..2025-12;B2B;n/a;no\n"
        "HH-4;hh.ru;Кузнецов Олег;Москва;+79991112236;e@b.ru;Sales;2021-01..2025-12;B2B;\u2014;no\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_salary"
    assert ar.main(["--responses", str(resp_csv), "--max-salary", "100000", "--out-dir", str(out_dir)]) == 0
    rep = json.loads((out_dir / "recruitment_audit.json").read_text(encoding="utf-8"))
    assert rep["summary"]["total_candidates"] == 4
    assert all(c["salary_expectation_rub"] == "0.00" for c in rep["candidates"])

    assert ar.main(["--help"]) == 0
    assert ar.main(["--nonexistent-bad-flag"]) == 1
