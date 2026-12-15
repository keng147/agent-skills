from __future__ import annotations

import csv
import json
import plistlib
import sys
from pathlib import Path

import pytest

SKILL_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SKILL_ROOT.parents[1]
SCRIPTS_DIR = SKILL_ROOT / "scripts"
PUBLISHING_DIR = REPO_ROOT / "publishing"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
if str(PUBLISHING_DIR) not in sys.path:
    sys.path.insert(0, str(PUBLISHING_DIR))

import audit_mobile_152fz as auditor
try:
    import publish_gitverse
except ImportError:
    publish_gitverse = None  # type: ignore[assignment]


def test_mob152_001_foreign_sdks_android_and_ios(tmp_path: Path) -> None:
    (tmp_path / "build.gradle.kts").write_text(
        """
        dependencies {
            implementation("com.google.firebase:firebase-analytics:22.0.2")
            implementation("com.google.firebase:firebase-crashlytics:19.0.3")
            implementation("com.appsflyer:af-android-sdk:6.14.2")
            implementation("io.branch.sdk.android:library:5.12.0")
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "Podfile.lock").write_text(
        """
        PODS:
          - FBSDKCoreKit (17.0.0)
          - Amplitude (8.17.1)
          - OneSignalXCFramework (5.2.0)
        """,
        encoding="utf-8",
    )

    report, findings, scanned = auditor.run_audit(tmp_path)
    assert len(scanned) == 2
    mob1 = [f for f in findings if f.rule_id == "MOB152_001"]
    assert len(mob1) == 7
    assert all(f.severity == "critical" for f in mob1)
    assert report["summary"]["by_rule"]["MOB152_001"] == 7


def test_mob152_001_flutter_pubspec_yaml(tmp_path: Path) -> None:
    (tmp_path / "pubspec.yaml").write_text(
        """
        name: demo_flutter
        dependencies:
          flutter:
            sdk: flutter
          firebase_analytics: ^11.0.0
          adjust_sdk: ^4.38.1
          mixpanel_flutter: ^2.3.1
        """,
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob1 = [f for f in findings if f.rule_id == "MOB152_001"]
    assert len(mob1) == 3
    assert all(f.platform == "flutter" for f in mob1)


def test_mob152_001_react_native_package_json(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "rn-shop",
                "dependencies": {
                    "react-native": "0.74.0",
                    "@react-native-firebase/analytics": "^20.1.0",
                    "react-native-appsflyer": "^6.14.0",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob1 = [f for f in findings if f.rule_id == "MOB152_001"]
    assert len(mob1) == 2
    assert all(f.platform == "react-native" for f in mob1)


def test_mob152_002_gms_lockin_without_rustore(tmp_path: Path) -> None:
    (tmp_path / "build.gradle").write_text(
        """
        dependencies {
            implementation 'com.google.firebase:firebase-messaging:24.0.0'
            implementation 'com.android.billingclient:billing:7.0.0'
        }
        """,
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob2 = [f for f in findings if f.rule_id == "MOB152_002"]
    assert len(mob2) == 2
    assert all(f.severity == "high" for f in mob2)


def test_mob152_002_rustore_fallback_clears_lockin(tmp_path: Path) -> None:
    (tmp_path / "build.gradle.kts").write_text(
        """
        dependencies {
            implementation("com.google.firebase:firebase-messaging:24.0.0")
            implementation("ru.rustore.sdk:pushclient:6.1.0")
            implementation("com.android.billingclient:billing:7.0.0")
            implementation("ru.rustore.sdk:billingclient:6.1.0")
        }
        """,
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob2 = [f for f in findings if f.rule_id == "MOB152_002"]
    assert mob2 == []


def test_mob152_003_high_risk_android_permissions(tmp_path: Path) -> None:
    (tmp_path / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ru.test.app">
            <uses-permission android:name="android.permission.READ_CONTACTS" />
            <uses-permission android:name="android.permission.READ_CALL_LOG" />
            <uses-permission android:name="android.permission.READ_SMS" />
            <uses-permission android:name="android.permission.RECEIVE_SMS" />
            <uses-permission android:name="android.permission.ACCESS_BACKGROUND_LOCATION" />
            <uses-permission android:name="android.permission.READ_PHONE_STATE" />
            <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />
            <uses-permission android:name="android.permission.RECORD_AUDIO" />
            <uses-permission android:name="android.permission.CAMERA" />
            <application android:allowBackup="false" android:usesCleartextTraffic="false" />
        </manifest>
        """,
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob3 = [f for f in findings if f.rule_id == "MOB152_003"]
    assert len(mob3) == 9
    assert all(f.severity == "critical" for f in mob3)


def test_mob152_004_ios_info_plist_empty_and_att_missing(tmp_path: Path) -> None:
    plist_bytes = plistlib.dumps(
        {
            "CFBundleIdentifier": "ru.test.ios",
            "NSCameraUsageDescription": "   ",
            "NSPhotoLibraryUsageDescription": "Для загрузки чеков.",
        }
    )
    (tmp_path / "Info.plist").write_bytes(plist_bytes)
    (tmp_path / "Podfile").write_text("pod 'AppsFlyerFramework'\n", encoding="utf-8")

    _, findings, _ = auditor.run_audit(tmp_path)
    mob4 = [f for f in findings if f.rule_id == "MOB152_004"]
    assert len(mob4) == 2
    titles = {f.title for f in mob4}
    assert any("NSCameraUsageDescription" in t for t in titles)
    assert any("NSUserTrackingUsageDescription" in t for t in titles)


def test_mob152_004_ios_permissionless_app_not_flagged(tmp_path: Path) -> None:
    plist_bytes = plistlib.dumps({"CFBundleIdentifier": "ru.test.minimal"})
    (tmp_path / "Info.plist").write_bytes(plist_bytes)

    _, findings, _ = auditor.run_audit(tmp_path)
    mob4 = [f for f in findings if f.rule_id == "MOB152_004"]
    assert mob4 == []


def test_mob152_004_skips_test_and_framework_plists_and_handles_bplist(tmp_path: Path) -> None:
    (tmp_path / "Podfile").write_text("pod 'AppsFlyerFramework'\n", encoding="utf-8")
    tests_dir = tmp_path / "ios" / "RunnerTests"
    ui_tests_dir = tmp_path / "ios" / "RunnerUITests"
    flutter_dir = tmp_path / "ios" / "Flutter"
    tests_dir.mkdir(parents=True)
    ui_tests_dir.mkdir(parents=True)
    flutter_dir.mkdir(parents=True)

    empty_plist = plistlib.dumps({"CFBundleIdentifier": "ru.test.unit", "NSCameraUsageDescription": ""})
    (tests_dir / "Info.plist").write_bytes(empty_plist)
    (ui_tests_dir / "Info.plist").write_bytes(empty_plist)
    (flutter_dir / "AppFrameworkInfo.plist").write_bytes(empty_plist)

    # Binary plist (bplist00) for actual Runner
    runner_dir = tmp_path / "ios" / "Runner"
    runner_dir.mkdir(parents=True)
    bplist_bytes = plistlib.dumps(
        {
            "CFBundleIdentifier": "ru.test.app",
            "NSCameraUsageDescription": "   ",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        },
        fmt=plistlib.FMT_BINARY,
    )
    assert bplist_bytes.startswith(b"bplist00")
    (runner_dir / "Info.plist").write_bytes(bplist_bytes)

    _, findings, _ = auditor.run_audit(tmp_path)
    mob4 = [f for f in findings if f.rule_id == "MOB152_004"]
    mob5 = [f for f in findings if f.rule_id == "MOB152_005"]
    assert all("Tests" not in f.file and "AppFrameworkInfo" not in f.file for f in mob4)
    assert len(mob4) == 2  # empty NSCameraUsageDescription + missing ATT
    assert len(mob5) == 1


def test_mob152_001_no_false_positives_admob_and_repo_dedup(tmp_path: Path) -> None:
    (tmp_path / "Podfile").write_text(
        "pod 'CustomLib', :git => 'https://example.com/lib.git', branch: 'main'\n"
        "pod 'AudioWave', :path => '../audio_amplitude'\n"
        "# adjust: true\n",
        encoding="utf-8",
    )
    (tmp_path / "pubspec.yaml").write_text(
        "dependencies:\n"
        "  audio_amplitude: ^1.0.0\n"
        "  auto_adjust: ^2.0.0\n"
        "  firebase_analytics: ^11.0.0\n"
        "  google_mobile_ads: ^5.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "build.gradle.kts").write_text(
        'dependencies {\n'
        '    implementation("com.google.firebase:firebase-analytics:22.0.2")\n'
        '    implementation("com.google.android.gms:play-services-ads:23.0.0")\n'
        '}\n',
        encoding="utf-8",
    )
    _, findings, _ = auditor.run_audit(tmp_path)
    mob1 = [f for f in findings if f.rule_id == "MOB152_001"]
    titles = [f.title for f in mob1]
    # firebase-analytics and google-mobile-ads each reported ONCE across the whole repo
    assert len(mob1) == 2
    assert any("Firebase Analytics" in t for t in titles)
    assert any("Google Mobile Ads" in t for t in titles)


def test_android_debug_profile_manifests_skipped_and_omitted_allow_backup_flagged(tmp_path: Path) -> None:
    debug_dir = tmp_path / "android" / "app" / "src" / "debug"
    profile_dir = tmp_path / "android" / "app" / "src" / "profile"
    main_dir = tmp_path / "android" / "app" / "src" / "main"
    debug_dir.mkdir(parents=True)
    profile_dir.mkdir(parents=True)
    main_dir.mkdir(parents=True)

    non_prod_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:debuggable="true" android:usesCleartextTraffic="true" />'
        '</manifest>'
    )
    (debug_dir / "AndroidManifest.xml").write_text(non_prod_xml, encoding="utf-8")
    (profile_dir / "AndroidManifest.xml").write_text(non_prod_xml, encoding="utf-8")

    # Main manifest omits android:allowBackup (defaults to true in Android)
    (main_dir / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:usesCleartextTraffic="false" />'
        '</manifest>',
        encoding="utf-8",
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    assert not any("src/debug/" in f.file or "src/profile/" in f.file for f in findings)
    mob6 = [f for f in findings if f.rule_id == "MOB152_006"]
    assert len(mob6) == 1
    assert "allowBackup" in mob6[0].title


def test_mob152_005_cleartext_http_android_and_ios(tmp_path: Path) -> None:
    (tmp_path / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ru.test.http">
            <application android:allowBackup="false" android:usesCleartextTraffic="true" />
        </manifest>
        """,
        encoding="utf-8",
    )
    (tmp_path / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "ru.test.http",
                "NSCameraUsageDescription": "Для сканирования QR-кодов.",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            }
        )
    )

    _, findings, _ = auditor.run_audit(tmp_path)
    mob5 = [f for f in findings if f.rule_id == "MOB152_005"]
    assert len(mob5) == 2
    assert {f.platform for f in mob5} == {"android", "ios"}
    assert all(f.severity == "critical" for f in mob5)


def test_mob152_006_debuggable_and_allow_backup(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ru.test.bad">
            <application android:debuggable="true" android:allowBackup="true" />
        </manifest>
        """,
        encoding="utf-8",
    )
    _, bad_findings, _ = auditor.run_audit(bad_dir)
    mob6_bad = [f for f in bad_findings if f.rule_id == "MOB152_006"]
    assert len(mob6_bad) == 2
    assert all(f.severity == "medium" for f in mob6_bad)

    good_dir = tmp_path / "good"
    good_dir.mkdir()
    (good_dir / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ru.test.good">
            <application
                android:allowBackup="true"
                android:dataExtractionRules="@xml/data_extraction_rules"
                android:usesCleartextTraffic="false" />
        </manifest>
        """,
        encoding="utf-8",
    )
    _, good_findings, _ = auditor.run_audit(good_dir)
    assert good_findings == []


def test_clean_project_passes_strict_exit_0(tmp_path: Path) -> None:
    app_dir = tmp_path / "clean_app"
    app_dir.mkdir()
    out_dir = tmp_path / "out"

    (app_dir / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="ru.clean.app">
            <uses-permission android:name="android.permission.INTERNET" />
            <application android:allowBackup="false" android:usesCleartextTraffic="false" />
        </manifest>
        """,
        encoding="utf-8",
    )
    (app_dir / "build.gradle.kts").write_text(
        """
        dependencies {
            implementation("io.appmetrica.analytics:analytics:7.0.0")
            implementation("ru.rustore.sdk:pushclient:6.1.0")
            implementation("ru.rustore.sdk:billingclient:6.1.0")
        }
        """,
        encoding="utf-8",
    )
    (app_dir / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "ru.clean.app",
                "NSCameraUsageDescription": "Для сканирования QR-кода СБП.",
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
            }
        )
    )

    rc = auditor.main(["--target", str(app_dir), "--out-dir", str(out_dir), "--strict"])
    assert rc == 0
    report = json.loads((out_dir / "mobile_152fz_audit.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["compliance_readiness_pct"] == "100.00"
    assert report["summary"]["critical_high_share_pct"] == "0.00"


def test_strict_mode_exits_2_on_sample_app(tmp_path: Path) -> None:
    sample_app = SKILL_ROOT / "examples" / "sample_app"
    out_dir = tmp_path / "strict_out"

    rc = auditor.main(["--target", str(sample_app), "--out-dir", str(out_dir), "--strict"])
    assert rc == 2
    assert (out_dir / "mobile_152fz_audit.json").exists()
    assert (out_dir / "mobile_152fz_audit.md").exists()
    assert (out_dir / "mobile_152fz_audit.csv").exists()

    report = json.loads((out_dir / "mobile_152fz_audit.json").read_text(encoding="utf-8"))
    rules_found = set(report["summary"]["by_rule"].keys())
    assert {"MOB152_001", "MOB152_002", "MOB152_003", "MOB152_004", "MOB152_005", "MOB152_006"}.issubset(rules_found)


def test_invalid_path_and_empty_dir_exit_1(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    out_dir = tmp_path / "out"
    assert auditor.main(["--target", str(missing), "--out-dir", str(out_dir)]) == 1

    empty_dir = tmp_path / "empty_repo"
    empty_dir.mkdir()
    (empty_dir / "README.md").write_text("hello", encoding="utf-8")
    assert auditor.main(["--target", str(empty_dir), "--out-dir", str(out_dir)]) == 1


def test_csv_formula_injection_protection(tmp_path: Path) -> None:
    assert auditor.sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert auditor.sanitize_csv_cell("+1+1").startswith("'")
    assert auditor.sanitize_csv_cell("-2+3").startswith("'")
    assert auditor.sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert auditor.sanitize_csv_cell(" =HYPERLINK(\"http://evil\")").startswith("'")
    assert auditor.sanitize_csv_cell("normal_text") == "normal_text"

    app_dir = tmp_path / "inj_app"
    app_dir.mkdir()
    (app_dir / "build.gradle").write_text(
        '=cmd|"/C calc"!A0 implementation "com.google.firebase:firebase-analytics:22.0.0"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = auditor.main(["--target", str(app_dir), "--out-dir", str(out_dir)])
    assert rc == 0

    with (out_dir / "mobile_152fz_audit.csv").open("r", encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["snippet"].startswith("'=")


def test_decimal_risk_summary_and_skip_dirs(tmp_path: Path) -> None:
    (tmp_path / "build.gradle.kts").write_text(
        'implementation("com.google.firebase:firebase-analytics:22.0.2")\n',
        encoding="utf-8",
    )
    ignored = tmp_path / "node_modules" / "pkg"
    ignored.mkdir(parents=True)
    (ignored / "package.json").write_text(
        json.dumps({"dependencies": {"mixpanel-react-native": "1.0.0"}}),
        encoding="utf-8",
    )

    report, findings, scanned = auditor.run_audit(tmp_path)
    assert scanned == ["build.gradle.kts"]
    assert len(findings) == 1
    s = report["summary"]
    assert s["weighted_risk_points"] == "10.00"
    assert s["risk_score_per_file"] == "10.00"
    assert s["critical_high_share_pct"] == "100.00"
    assert s["compliance_readiness_pct"] == "90.00"


def test_publish_gitverse_render_manifests() -> None:
    if publish_gitverse is None:
        pytest.skip("publishing/ not present in standalone public export")
    templates_dir = REPO_ROOT / "publishing" / "152fz-mobile-sdk-privacy-audit"
    rendered = publish_gitverse.render_manifests(
        templates_dir,
        "Nvd147",
        skill_slug="152fz-mobile-sdk-privacy-audit",
    )
    assert set(rendered.keys()) == {"ru", "en"}
    for locale in ("ru", "en"):
        data = rendered[locale]
        assert data["name"] == "152fz-mobile-sdk-privacy-audit"
        assert data["category"] == "Development"
        assert data["author"] == "Nvd147"
        assert "Nvd147/agent-skills/152fz-mobile-sdk-privacy-audit" in data["skill_link"]
        disk_rendered = json.loads(
            (templates_dir / "rendered" / locale / "152fz-mobile-sdk-privacy-audit.json").read_text(encoding="utf-8")
        )
        assert disk_rendered == data


FORBIDDEN_OUTPUT_TOKENS = (
    "keng" + "147",
    "ru-office" + "-extensions",
    "03-step" + "-recorder",
    "b24-growth" + "-suite",
    "skills" + "-pilot",
    "C:" + "\\Users",
    "C:" + "\\\\Users",
    "\u2014",
)


def test_cli_help_exit_0_and_bad_args_exit_1(capsys: pytest.CaptureFixture[str]) -> None:
    assert auditor.main(["--help"]) == 0
    assert auditor.main([]) == 1
    assert auditor.main(["--target"]) == 1
    capsys.readouterr()


def test_csv_keeps_valid_phones_and_negative_numbers() -> None:
    assert auditor.sanitize_csv_cell("+79001234567") == "+79001234567"
    assert auditor.sanitize_csv_cell("-7") == "-7"
    assert auditor.sanitize_csv_cell("-7.25") == "-7.25"
    assert auditor.sanitize_csv_cell("-7,25") == "-7,25"
    assert auditor.sanitize_csv_cell("+7 900 123") == "'+7 900 123"
    assert auditor.sanitize_csv_cell("@cmd") == "'@cmd"


def test_mob152_004_skips_plists_in_any_tests_directory(tmp_path: Path) -> None:
    empty_plist = plistlib.dumps({"CFBundleIdentifier": "ru.test", "NSCameraUsageDescription": ""})
    for d in ("ios/MyAppTests-Helpers", "ios/IntegrationTestsSuite", "ios/RunnerUITests"):
        target_dir = tmp_path / d
        target_dir.mkdir(parents=True)
        (target_dir / "Info.plist").write_bytes(empty_plist)
    (tmp_path / "ios" / "Runner").mkdir(parents=True)
    (tmp_path / "ios" / "Runner" / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "ru.test.app", "NSCameraUsageDescription": "Для сканирования чеков."})
    )
    _, findings, _ = auditor.run_audit(tmp_path)
    assert [f for f in findings if f.rule_id == "MOB152_004"] == []


def test_mob152_004_att_missing_only_when_tracking_sdk_present(tmp_path: Path) -> None:
    (tmp_path / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "ru.test", "NSCameraUsageDescription": "Для фото профиля."})
    )
    (tmp_path / "Podfile").write_text("pod 'Alamofire'\n", encoding="utf-8")
    _, clean, _ = auditor.run_audit(tmp_path)
    assert [f for f in clean if f.rule_id == "MOB152_004"] == []

    (tmp_path / "Podfile").write_text("pod 'Alamofire'\npod 'Mixpanel-swift'\n", encoding="utf-8")
    _, tracked, _ = auditor.run_audit(tmp_path)
    mob4 = [f for f in tracked if f.rule_id == "MOB152_004"]
    assert len(mob4) == 1
    assert "NSUserTrackingUsageDescription" in mob4[0].title


def test_mob152_001_generic_adjust_amplitude_branch_words_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n"
        "    implementation 'com.example:image-adjust:1.0'\n"
        "    implementation 'com.example:audio-amplitude-meter:2.0'\n"
        "    implementation 'com.example:branch-picker:1.0'\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "Podfile").write_text(
        "pod 'Lib', :git => 'https://example.com/lib.git', :branch => 'main'\n"
        "pod 'Lib2', :git => 'https://example.com/lib2.git', branch: 'develop'\n",
        encoding="utf-8",
    )
    _, findings, _ = auditor.run_audit(tmp_path)
    assert [f for f in findings if f.rule_id == "MOB152_001"] == []

    (tmp_path / "build.gradle").write_text(
        "dependencies {\n"
        "    implementation 'com.adjust.sdk:adjust-android:4.38.0'\n"
        "    implementation 'com.amplitude:analytics-android:1.16.0'\n"
        "    implementation 'io.branch.sdk.android:library:5.9.0'\n"
        "}\n",
        encoding="utf-8",
    )
    _, real, _ = auditor.run_audit(tmp_path)
    titles = sorted(f.title for f in real if f.rule_id == "MOB152_001")
    assert len(titles) == 3
    assert any("Adjust" in t for t in titles)
    assert any("Amplitude" in t for t in titles)
    assert any("Branch" in t for t in titles)


def test_sample_output_hygiene_and_relative_target() -> None:
    if not (Path(__file__).resolve().parents[1] / "examples" / "sample_output").is_dir():
        pytest.skip("examples/sample_output omitted in public export")
    sample_out = SKILL_ROOT / "examples" / "sample_output"
    files = [p for p in sample_out.iterdir() if p.is_file()]
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8-sig")
        for token in FORBIDDEN_OUTPUT_TOKENS:
            assert token not in text, f"{token!r} found in {path.name}"
    data = json.loads((sample_out / "mobile_152fz_audit.json").read_text(encoding="utf-8"))
    assert not Path(data["target"]).is_absolute()
    script_text = (SCRIPTS_DIR / "audit_mobile_152fz.py").read_text(encoding="utf-8")
    for token in FORBIDDEN_OUTPUT_TOKENS[:5]:
        assert token not in script_text


def test_mob152_001_podfile_lock_branchsdk_and_spm_package_resolved(tmp_path: Path) -> None:
    (tmp_path / "Podfile.lock").write_text(
        "PODS:\n  - BranchSDK (3.5.0)\n",
        encoding="utf-8",
    )
    (tmp_path / "Package.resolved").write_text(
        json.dumps(
            {
                "pins": [
                    {
                        "identity": "ios_sdk",
                        "location": "https://github.com/adjust/ios_sdk.git",
                    },
                    {
                        "identity": "amplitude-swift",
                        "location": "https://github.com/amplitude/Amplitude-Swift.git",
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    _, findings, _ = auditor.run_audit(tmp_path)
    mob1 = [f for f in findings if f.rule_id == "MOB152_001"]
    titles = [f.title for f in mob1]
    assert len(mob1) == 3
    assert any("Branch" in t for t in titles)
    assert any("Adjust" in t for t in titles)
    assert any("Amplitude" in t for t in titles)


def test_non_prod_android_manifests_skip_mob152_003_and_accurate_files_scanned(tmp_path: Path) -> None:
    non_prod_manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<uses-permission android:name="android.permission.READ_SMS" />'
        '<application android:debuggable="true" android:usesCleartextTraffic="true" />'
        '</manifest>'
    )
    for rel in ("android/app/src/debug", "android/app/src/profile", "android/app/src/test", "android/app/src/androidTest"):
        d = tmp_path / rel
        d.mkdir(parents=True)
        (d / "AndroidManifest.xml").write_text(non_prod_manifest, encoding="utf-8")

    tests_ios = tmp_path / "ios" / "RunnerTests"
    tests_ios.mkdir(parents=True)
    (tests_ios / "Info.plist").write_bytes(
        plistlib.dumps({"CFBundleIdentifier": "ru.test.unit", "NSCameraUsageDescription": ""})
    )

    main_dir = tmp_path / "android" / "app" / "src" / "main"
    main_dir.mkdir(parents=True)
    (main_dir / "AndroidManifest.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:allowBackup="false" android:usesCleartextTraffic="false" />'
        '</manifest>',
        encoding="utf-8",
    )

    report, findings, scanned = auditor.run_audit(tmp_path)
    assert findings == []
    assert scanned == ["android/app/src/main/AndroidManifest.xml"]
    assert report["summary"]["files_scanned"] == 1
