import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_v2 as cfg
from classify_v2 import classify_package
from indicators_v2 import (
    DEFINITIONS,
    READ_CELL_BROADCASTS,
    READ_MEDIA_VISUAL_USER_SELECTED,
    accept_host,
    compute_a,
    compute_f_backup,
    compute_f_cleartext,
    compute_f_debug,
    compute_n,
    compute_p,
    effective_exported,
    is_unprotected,
    m_exp_decision,
    load_extension_entries,
    load_permission_lists,
    load_psl,
    percentile_ranks,
    registrable_domain,
    exported_after_resolution,
    find_decoded_application_attr,
    find_decoded_component_attr,
    resolve_decoded_bool_attribute,
    qualifier_bool_variants,
)

PSL = load_psl(os.path.join(DEFINITIONS, "public_suffix_list_9dfbe81.dat"))
EXT = load_extension_entries()
PERM_LISTS = load_permission_lists(
    os.path.join(DEFINITIONS, "dangerous_permissions_v2.csv")
)
MINI_CATALOG = [
    {
        "prefix": "com.adsdk.",
        "sdk_name": "AdSDK",
        "category": "ads",
        "source": "test",
        "match_type": "prefix",
    }
]
APP_ID = "com.myapp"


def attr(pkg):
    return classify_package(pkg, APP_ID, MINI_CATALOG, cfg)[0]


class ExportedTests(unittest.TestCase):
    def test_explicit_true(self):
        self.assertEqual(
            effective_exported("true", False, "activity", 28), "yes"
        )

    def test_explicit_false(self):
        self.assertEqual(
            effective_exported("false", True, "activity", 28), "no"
        )

    def test_absent_with_intent_filter(self):
        self.assertEqual(
            effective_exported("", True, "activity", 30), "yes"
        )

    def test_absent_without_intent_filter(self):
        self.assertEqual(
            effective_exported("", False, "activity", 30), "no"
        )

    def test_absent_intent_filter_target_31_anomaly(self):
        self.assertEqual(
            effective_exported("", True, "activity", 31), "anomaly"
        )
        self.assertEqual(
            effective_exported("", True, "activity-alias", 31), "anomaly"
        )

    def test_provider_absent_16_and_17(self):
        self.assertEqual(
            effective_exported("", False, "provider", 16), "yes"
        )
        self.assertEqual(
            effective_exported("", False, "provider", 17), "no"
        )

    def test_launcher_excluded_from_unprotected_score(self):
        self.assertEqual(
            m_exp_decision("true", True, "activity", 28, "", "", "", True),
            "exclude_launcher",
        )
        self.assertEqual(
            m_exp_decision("true", True, "activity", 28, "", "", "", False),
            "count",
        )

    def test_provider_read_permission_only_is_protected(self):
        self.assertFalse(
            is_unprotected("provider", "", "android.permission.READ", "")
        )
        self.assertTrue(
            is_unprotected("provider", "", "", "")
        )


class CleartextTests(unittest.TestCase):
    def test_nsc_base_config_true(self):
        nsc = {
            "base_config_present": "True",
            "base_config_cleartext": "true",
            "n_domain_config_cleartext_true": "0",
        }
        self.assertEqual(compute_f_cleartext(nsc, "false", 33), 1)

    def test_nsc_base_absent_target_27_and_28(self):
        nsc_abs = {
            "base_config_present": "False",
            "base_config_cleartext": "absent",
            "n_domain_config_cleartext_true": "0",
        }
        self.assertEqual(compute_f_cleartext(nsc_abs, "false", 27), 1)
        self.assertEqual(compute_f_cleartext(nsc_abs, "false", 28), 0)

    def test_nsc_domain_config_true_only(self):
        nsc = {
            "base_config_present": "True",
            "base_config_cleartext": "false",
            "n_domain_config_cleartext_true": "1",
        }
        self.assertEqual(compute_f_cleartext(nsc, "false", 33), 1)

    def test_nsc_present_uct_true_base_false_expect_0(self):
        nsc = {
            "base_config_present": "True",
            "base_config_cleartext": "false",
            "n_domain_config_cleartext_true": "0",
        }
        self.assertEqual(compute_f_cleartext(nsc, "true", 24), 0)

    def test_no_nsc_explicit_attribute(self):
        self.assertEqual(compute_f_cleartext(None, "true", 33), 1)
        self.assertEqual(compute_f_cleartext(None, "false", 24), 0)

    def test_no_nsc_target_27_and_28_defaults(self):
        self.assertEqual(compute_f_cleartext(None, "", 27), 1)
        self.assertEqual(compute_f_cleartext(None, "", 28), 0)

    def test_f_debug_and_backup(self):
        self.assertEqual(compute_f_debug("true"), 1)
        self.assertEqual(compute_f_debug(""), 0)
        self.assertEqual(compute_f_debug("false"), 0)
        self.assertEqual(compute_f_backup(""), 1)
        self.assertEqual(compute_f_backup("true"), 1)
        self.assertEqual(compute_f_backup("false"), 0)


class PermissionTests(unittest.TestCase):
    def _p(self, decls, min_sdk=24):
        vals, uncast = compute_p(decls, min_sdk, PERM_LISTS)
        return vals, uncast

    def test_duplicate_declarations(self):
        decls = [
            {"tag": "uses-permission", "name": "android.permission.CAMERA", "max_sdk_version": ""},
            {"tag": "uses-permission", "name": "android.permission.CAMERA", "max_sdk_version": ""},
        ]
        vals, _ = self._p(decls)
        self.assertEqual(vals["P"], 1)

    def test_uses_permission_sdk_23_counted(self):
        decls = [
            {
                "tag": "uses-permission-sdk-23",
                "name": "android.permission.CAMERA",
                "max_sdk_version": "",
            }
        ]
        vals, _ = self._p(decls)
        self.assertEqual(vals["P"], 1)

    def test_max_sdk_below_equal_above_min_sdk(self):
        below = [
            {
                "tag": "uses-permission",
                "name": "android.permission.CAMERA",
                "max_sdk_version": "23",
            }
        ]
        equal = [
            {
                "tag": "uses-permission",
                "name": "android.permission.CAMERA",
                "max_sdk_version": "24",
            }
        ]
        above = [
            {
                "tag": "uses-permission",
                "name": "android.permission.CAMERA",
                "max_sdk_version": "25",
            }
        ]
        self.assertEqual(self._p(below)[0]["P"], 0)
        self.assertEqual(self._p(equal)[0]["P"], 1)
        self.assertEqual(self._p(above)[0]["P"], 1)
        self.assertEqual(self._p(below)[0]["P_declared"], 1)

    def test_malformed_name_not_matched(self):
        decls = [
            {
                "tag": "uses-permission",
                "name": 'android.permission.WRITE_EXTERNAL_STORAGE" android:maxSdkVersion="29',
                "max_sdk_version": "",
            }
        ]
        vals, _ = self._p(decls)
        self.assertEqual(vals["P"], 0)

    def test_read_cell_broadcasts_only_in_p_all(self):
        decls = [
            {
                "tag": "uses-permission",
                "name": READ_CELL_BROADCASTS,
                "max_sdk_version": "",
            }
        ]
        vals, _ = self._p(decls)
        self.assertEqual(vals["P"], 0)
        self.assertEqual(vals["P_all"], 1)
        self.assertEqual(vals["P_ext"], 0)

    def test_read_media_visual_user_selected_only_in_p_ext(self):
        decls = [
            {
                "tag": "uses-permission",
                "name": READ_MEDIA_VISUAL_USER_SELECTED,
                "max_sdk_version": "",
            }
        ]
        vals, _ = self._p(decls)
        self.assertEqual(vals["P"], 0)
        self.assertEqual(vals["P_ext"], 1)
        self.assertEqual(vals["P_all"], 0)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.primary = {
            ("android.foo.Bar", "open"): {},
            ("android.foo.Bar", "cond"): {},
        }
        self.axp = {("android.axp.X", "y"): {}}
        self.conditional = {("android.foo.Bar", "cond")}

    def _run(self, calls):
        return compute_a(
            calls,
            APP_ID,
            MINI_CATALOG,
            {},
            self.primary,
            self.axp,
            self.conditional,
        )

    def test_distinct_pairs_versus_call_sites(self):
        calls = [
            {
                "caller_package": "com.adsdk.a",
                "target_class": "android.foo.Bar",
                "target_method": "open",
                "n_callsites": 3,
            },
            {
                "caller_package": "com.adsdk.b",
                "target_class": "android.foo.Bar",
                "target_method": "open",
                "n_callsites": 4,
            },
        ]
        r = self._run(calls)
        self.assertEqual(attr("com.adsdk.a"), "sdk")
        self.assertEqual(r["A"], 1)
        self.assertEqual(r["A_calls"], 7)

    def test_non_sdk_caller_excluded_from_a_included_in_a_all(self):
        calls = [
            {
                "caller_package": "com.myapp.ui",
                "target_class": "android.foo.Bar",
                "target_method": "open",
                "n_callsites": 2,
            }
        ]
        r = self._run(calls)
        self.assertEqual(attr("com.myapp.ui"), "first_party")
        self.assertEqual(r["A"], 0)
        self.assertEqual(r["A_calls"], 0)
        self.assertEqual(r["A_all"], 1)

    def test_axplorer_only_row_only_in_a_union(self):
        calls = [
            {
                "caller_package": "com.adsdk.a",
                "target_class": "android.axp.X",
                "target_method": "y",
                "n_callsites": 1,
            }
        ]
        r = self._run(calls)
        self.assertEqual(r["A"], 0)
        self.assertEqual(r["A_all"], 0)
        self.assertEqual(r["A_union"], 1)

    def test_conditional_excluded_from_a_noncond(self):
        calls = [
            {
                "caller_package": "com.adsdk.a",
                "target_class": "android.foo.Bar",
                "target_method": "cond",
                "n_callsites": 1,
            }
        ]
        r = self._run(calls)
        self.assertEqual(r["A"], 1)
        self.assertEqual(r["A_noncond"], 0)


class HostTests(unittest.TestCase):
    def _n(self, recs):
        return compute_n(recs, APP_ID, MINI_CATALOG, {}, PSL, EXT)

    def test_frozen_denylist_subdomain(self):
        self.assertFalse(
            accept_host("foo.example.com", False, PSL, EXT, True)
        )
        r = self._n(
            [
                {
                    "host": "foo.example.com",
                    "caller_package": "com.adsdk.a",
                    "ip_literal": False,
                }
            ]
        )
        self.assertEqual(r["N"], 0)
        self.assertEqual(r["N_all"], 0)

    def test_extension_sub_w3_org_denied(self):
        self.assertFalse(accept_host("sub.w3.org", False, PSL, EXT, True))
        self.assertTrue(accept_host("sub.w3.org", False, PSL, EXT, False))
        r = self._n(
            [
                {
                    "host": "sub.w3.org",
                    "caller_package": "com.adsdk.a",
                    "ip_literal": False,
                }
            ]
        )
        self.assertEqual(r["N"], 0)
        self.assertEqual(r["N_frozen"], 1)

    def test_fake_tld_rejected(self):
        self.assertFalse(
            accept_host("javax.xml.xmlconstants", False, PSL, EXT, True)
        )

    def test_ip_literals(self):
        self.assertFalse(accept_host("127.0.0.1", True, PSL, EXT, True))
        self.assertFalse(accept_host("10.0.0.1", True, PSL, EXT, True))
        self.assertFalse(accept_host("::1", True, PSL, EXT, True))
        self.assertTrue(accept_host("8.8.8.8", True, PSL, EXT, True))

    def test_n_reg_collapses_vendor_subdomains(self):
        recs = [
            {
                "host": "a.example-vendor.com",
                "caller_package": "com.adsdk.a",
                "ip_literal": False,
            },
            {
                "host": "b.example-vendor.com",
                "caller_package": "com.adsdk.a",
                "ip_literal": False,
            },
        ]
        r = self._n(recs)
        self.assertEqual(r["N"], 2)
        self.assertEqual(r["N_reg"], 1)

    def test_psl_wildcard_and_exception(self):
        self.assertEqual(registrable_domain("foo.bar.ck", PSL), "foo.bar.ck")
        self.assertEqual(registrable_domain("www.ck", PSL), "www.ck")
        recs = [
            {
                "host": "foo.bar.ck",
                "caller_package": "com.adsdk.a",
                "ip_literal": False,
            },
            {
                "host": "www.ck",
                "caller_package": "com.adsdk.a",
                "ip_literal": False,
            },
        ]
        r = self._n(recs)
        self.assertEqual(r["N"], 2)
        self.assertEqual(r["N_reg"], 2)


class PercentileTests(unittest.TestCase):
    def test_ties_averaged(self):
        ranks = percentile_ranks([1, 1, 2])
        self.assertEqual(ranks, [1.5 / 3.0, 1.5 / 3.0, 3.0 / 3.0])

    def test_missing_excluded(self):
        ranks = percentile_ranks([1, None, 2])
        self.assertEqual(ranks[0], 1.0 / 2.0)
        self.assertIsNone(ranks[1])
        self.assertEqual(ranks[2], 2.0 / 2.0)


ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _write_decoded(root, app_attrs, activity_exported, bools, extra_bools=None):
    man = os.path.join(root, "AndroidManifest.xml")
    ET.register_namespace("android", ANDROID_NS)
    manifest = ET.Element("manifest", {"package": "com.example"})
    app = ET.SubElement(manifest, "application")
    for k, v in app_attrs.items():
        app.set("{%s}%s" % (ANDROID_NS, k), v)
    act = ET.SubElement(app, "activity")
    act.set("{%s}name" % ANDROID_NS, "com.example.A")
    act.set("{%s}exported" % ANDROID_NS, activity_exported)
    ET.ElementTree(manifest).write(man, encoding="utf-8", xml_declaration=True)
    values = os.path.join(root, "res", "values")
    os.makedirs(values, exist_ok=True)
    if bools is not None:
        res = ET.Element("resources")
        for name, val in bools.items():
            el = ET.SubElement(res, "bool", {"name": name})
            el.text = val
        ET.ElementTree(res).write(
            os.path.join(values, "bools.xml"), encoding="utf-8", xml_declaration=True
        )
    if extra_bools:
        for qual, mapping in extra_bools.items():
            d = os.path.join(root, "res", qual)
            os.makedirs(d, exist_ok=True)
            res = ET.Element("resources")
            for name, val in mapping.items():
                el = ET.SubElement(res, "bool", {"name": name})
                el.text = val
            ET.ElementTree(res).write(
                os.path.join(d, "bools.xml"), encoding="utf-8", xml_declaration=True
            )


class D028ResourceRefTests(unittest.TestCase):
    def test_resource_ref_resolves_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_decoded(
                tmp,
                {"debuggable": "@bool/dbg"},
                "@bool/exp",
                {"dbg": "true", "exp": "true"},
            )
            attr, err = find_decoded_application_attr(tmp, "debuggable")
            self.assertEqual(err, "")
            rec = resolve_decoded_bool_attribute(tmp, attr)
            self.assertEqual(rec["bool_name"], "dbg")
            self.assertEqual(rec["resolved_value"], "true")
            self.assertEqual(compute_f_debug("true"), 1)

    def test_resource_ref_resolves_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_decoded(
                tmp,
                {"usesCleartextTraffic": "@bool/uct"},
                "@bool/exp",
                {"uct": "false", "exp": "false"},
            )
            attr, err = find_decoded_application_attr(tmp, "usesCleartextTraffic")
            self.assertEqual(err, "")
            rec = resolve_decoded_bool_attribute(tmp, attr)
            self.assertEqual(rec["bool_name"], "uct")
            self.assertEqual(rec["resolved_value"], "false")
            self.assertEqual(compute_f_cleartext(None, "false", 33), 0)
            self.assertEqual(
                m_exp_decision("false", True, "activity", 28, "", "", "", False),
                "exclude",
            )

    def test_unresolvable_flag_missing_component_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_decoded(
                tmp,
                {"debuggable": "@bool/missing"},
                "@bool/missing",
                {},
            )
            attr, _err = find_decoded_application_attr(tmp, "debuggable")
            rec = resolve_decoded_bool_attribute(tmp, attr)
            self.assertEqual(rec["resolved_value"], "unresolved")
            self.assertIsNone(compute_f_debug(None))
            self.assertIsNone(compute_f_backup(None))
            self.assertIsNone(compute_f_cleartext(None, None, 33))
            cattr, _e = find_decoded_component_attr(
                tmp, "activity", "com.example.A", "exported"
            )
            crec = resolve_decoded_bool_attribute(tmp, cattr)
            self.assertEqual(crec["resolved_value"], "unresolved")
            self.assertEqual(
                exported_after_resolution("@bool/missing", None),
                "exclude_unresolved",
            )

    def test_qualifier_variant_reported_default_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_decoded(
                tmp,
                {"debuggable": "@bool/dbg"},
                "true",
                {"dbg": "true"},
                extra_bools={"values-night": {"dbg": "false"}},
            )
            rec = resolve_decoded_bool_attribute(tmp, "@bool/dbg")
            self.assertEqual(rec["resolved_value"], "true")
            self.assertEqual(rec["qualifier_variants"], "values-night=false")
            self.assertEqual(
                qualifier_bool_variants(tmp, "dbg", "true"), "values-night=false"
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
