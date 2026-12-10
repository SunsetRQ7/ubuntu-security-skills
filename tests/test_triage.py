"""Tests for ubuntu_cve_triage.

Tracker data here is hand-made in the shape Ubuntu's API returns (checked against a
live response, see tools/server-check.sh). Where a test uses real version numbers they
come from Canonical's own tables, noted next to the test. UCT_LIVE=1 also runs two
tests against the real tracker.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills" / "ubuntu-cve-triage" / "scripts"))

import ubuntu_cve_triage as t  # noqa: E402

NOBLE_IMAGE = t.Pkg("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed", "6.8.0-45.45")


class FakeHost(t.Host):
    def __init__(self, codename="noble", uname="6.8.0-45-generic", sig="Ubuntu 6.8.0-45.45-generic 6.8.12",
                 packages=None, modules=None, reboot=(False, []), livepatch=("absent", ""),
                 modprobe_dirs=None, owners=None, files=None):
        self.codename = codename
        self.uname = uname
        self.sig = sig
        self.packages = [NOBLE_IMAGE] if packages is None else packages
        self.modules = modules
        self.reboot = reboot
        self.lp = livepatch
        self.modprobe_dirs = modprobe_dirs or []
        self.owners = owners or {}
        self.files = files or {}

    def os_release(self):
        return {"ID": "ubuntu", "PRETTY_NAME": "Ubuntu 24.04 LTS", "VERSION_CODENAME": self.codename}

    def uname_r(self):
        return self.uname

    def version_signature(self):
        return self.sig

    def installed_packages(self):
        return self.packages

    def loaded_modules(self):
        return self.modules

    def reboot_flag(self):
        return self.reboot

    def livepatch(self):
        return self.lp

    def file_owner(self, path):
        return self.owners.get(path)

    def read_file(self, path, strip=True):
        if path in self.files:
            return self.files[path]
        return super().read_file(path, strip)


def entry(name, codename, status, description="", pocket="security"):
    return {"name": name, "source": name, "statuses": [
        {"release_codename": codename, "status": status, "description": description,
         "pocket": pocket, "component": None}]}


def data(*entries, priority="high", cvss3=7.8):
    return {"id": "CVE-2026-0001", "priority": priority, "cvss3": cvss3, "packages": list(entries)}


def report(entries, host=None, codename="noble", **kw):
    return t.build_report("CVE-2026-0001", data(*entries), host or FakeHost(), codename, "Ubuntu 24.04 LTS", **kw)


class DebVersions(unittest.TestCase):
    PAIRS = [
        ("1.0", "1.0", 0), ("1.0~rc1", "1.0", -1), ("1.0", "1.0+b1", -1), ("1:0.9", "2.0", 1),
        ("6.8.0-45.45", "6.8.0-46.46", -1), ("6.8.0-45.45", "6.8.0-45.9", 1),
        ("6.8.0-1015.16", "6.8.0-45.45", 1), ("2.1.4-2ubuntu1.7+esm4", "2.1.4-2ubuntu1.7+esm3", 1),
        ("2.1.4-2ubuntu1.7", "2.1.4-2ubuntu1.7+esm1", -1), ("1.2.3-1", "1.2.3-01", 0),
        ("1.0-1ubuntu0.1", "1.0-1", 1), ("0:1.0", "1.0", 0), ("1.0a", "1.0", 1), ("1.0~~", "1.0~", -1),
        ("5.15.0-91.101", "5.15.0-100.110", -1), ("9", "10", -1),
        ("6.8.0-117.117~22.04.1", "6.8.0-117.117", -1),
    ]

    def test_table(self):
        for a, b, want in self.PAIRS:
            self.assertEqual(t.deb_cmp(a, b), want, (a, b))
            self.assertEqual(t.deb_cmp(b, a), -want, (b, a))

    @unittest.skipUnless(shutil.which("dpkg"), "no dpkg here")
    def test_agrees_with_dpkg(self):
        def dpkg(a, op, b):
            return subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0
        for a, b, _ in self.PAIRS:
            got = t.deb_cmp(a, b)
            self.assertEqual(got < 0, dpkg(a, "lt", b), (a, b))
            self.assertEqual(got == 0, dpkg(a, "eq", b), (a, b))


class Parsing(unittest.TestCase):
    def test_pull_version(self):
        self.assertEqual(t.pull_version("6.8.0-58.60"), "6.8.0-58.60")
        self.assertEqual(t.pull_version("Fixed in 2:21.1.14"), "2:21.1.14")
        self.assertEqual(t.pull_version("2.1.4-2ubuntu1.7+esm4."), "2.1.4-2ubuntu1.7+esm4")
        for nothing in ("end of standard support", "", None):
            self.assertIsNone(t.pull_version(nothing))

    def test_signature(self):
        self.assertEqual(t.parse_signature("Ubuntu 6.8.0-45.45-generic 6.8.12"), ("6.8.0-45.45", "generic"))
        self.assertEqual(t.parse_signature("Ubuntu 6.8.0-1015.16-aws 6.8.12"), ("6.8.0-1015.16", "aws"))
        self.assertEqual(t.parse_signature("Ubuntu 7.0.0-12.12-generic 7.0.1"), ("7.0.0-12.12", "generic"))
        self.assertIsNone(t.parse_signature("Debian 6.1.0"))
        self.assertIsNone(t.parse_signature(None))

    def test_split_source(self):
        self.assertEqual(t.split_source("", "curl", "8.5.0-2"), ("curl", "8.5.0-2"))
        self.assertEqual(t.split_source("openssl", "libssl3t64", "3.0.13-0ubuntu3.1"), ("openssl", "3.0.13-0ubuntu3.1"))
        self.assertEqual(t.split_source("linux-signed (6.8.0-45.45)", "linux-image-x", "9"), ("linux-signed", "6.8.0-45.45"))

    def test_tracker_source(self):
        self.assertEqual(t.tracker_source("linux-signed"), "linux")
        self.assertEqual(t.tracker_source("linux-signed-hwe-6.8"), "linux-hwe-6.8")
        self.assertEqual(t.tracker_source("linux-signed-aws"), "linux-aws")
        self.assertEqual(t.tracker_source("linux"), "linux")

    def test_status_kinds(self):
        self.assertEqual(t.kind_of("released"), "fixed")
        self.assertEqual(t.kind_of("not-affected"), "not_affected")
        self.assertEqual(t.kind_of("DNE"), "not_affected")
        for s in ("needed", "pending", "needs-triage", "deferred", "ignored", "active"):
            self.assertEqual(t.kind_of(s), "open", s)
        self.assertEqual(t.kind_of("whatever"), "other")
        self.assertEqual(t.kind_of(None), "other")


class Kernel(unittest.TestCase):
    def check(self, status, desc, host=None, **kw):
        return report([entry("linux", "noble", status, desc)], host, **kw)

    def test_fixed_and_running(self):
        self.assertEqual(self.check("released", "6.8.0-40.40").verdict, t.FIXED)

    def test_same_version_is_fixed(self):
        self.assertEqual(self.check("released", "6.8.0-45.45").verdict, t.FIXED)

    def test_fixed_kernel_installed_not_running(self):
        host = FakeHost(packages=[
            NOBLE_IMAGE,
            t.Pkg("linux-image-6.8.0-58-generic", "6.8.0-58.60", "linux-signed", "6.8.0-58.60"),
            t.Pkg("linux-image-generic", "6.8.0-58.60", "linux-meta", "6.8.0-58.60")])
        r = self.check("released", "6.8.0-58.60", host)
        self.assertEqual(r.verdict, t.REBOOT_REQUIRED)
        self.assertEqual(r.items[0].newest_installed, "6.8.0-58.60")
        self.assertIn("sudo reboot", r.items[0].commands)

    def test_fix_not_installed(self):
        r = self.check("released", "6.8.0-58.60")
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)
        self.assertTrue(any("apt" in c for c in r.items[0].commands))

    def test_esm_by_version_or_pocket(self):
        self.assertIn("Ubuntu Pro", self.check("released", "6.8.0-58.60+esm1").items[0].message)
        r = report([entry("linux", "noble", "released", "6.8.0-58.60", pocket="esm-infra")])
        self.assertIn("Ubuntu Pro", r.items[0].message)

    def test_proposed_pocket_warning(self):
        r = report([entry("linux", "noble", "released", "6.8.0-58.60", pocket="proposed")])
        self.assertIn("proposed", r.items[0].message)

    def test_no_fix_yet(self):
        for s in ("needed", "pending", "deferred"):
            self.assertEqual(self.check(s, "").verdict, t.NO_FIX_YET, s)

    def test_not_affected(self):
        self.assertEqual(self.check("not-affected", "").verdict, t.NOT_AFFECTED)
        self.assertEqual(self.check("DNE", "").verdict, t.NOT_AFFECTED)

    def test_odd_tracker_answers_are_unknown(self):
        self.assertEqual(self.check("released", "").verdict, t.UNKNOWN)
        r = self.check("brand-new-status", "x")
        self.assertEqual(r.verdict, t.UNKNOWN)
        self.assertIn("brand-new-status", r.items[0].message)

    def test_no_status_for_this_release(self):
        r = report([entry("linux", "noble", "released", "6.8.0-40.40")], codename="jammy")
        self.assertEqual(r.verdict, t.UNKNOWN)

    def test_hwe_source_is_matched_by_name(self):
        host = FakeHost(codename="jammy", sig="Ubuntu 6.8.0-45.45~22.04.1-generic 6.8.12", packages=[
            t.Pkg("linux-image-6.8.0-45-generic", "6.8.0-45.45~22.04.1", "linux-signed-hwe-6.8", "6.8.0-45.45~22.04.1")])
        r = report([entry("linux", "jammy", "released", "5.15.0-100.110"),
                    entry("linux-hwe-6.8", "jammy", "released", "6.8.0-50.51~22.04.1")], host, codename="jammy")
        self.assertEqual([i.package for i in r.items], ["linux-hwe-6.8"])

    def test_container(self):
        r = self.check("released", "6.8.0-58.60", FakeHost(packages=[], sig=None))
        self.assertEqual(r.verdict, t.UNKNOWN)
        self.assertIn("container", r.items[0].message)

    def test_flavour_missing_from_tracker(self):
        host = FakeHost(uname="6.8.0-1015-aws", sig="Ubuntu 6.8.0-1015.16-aws 6.8.12", packages=[
            t.Pkg("linux-image-6.8.0-1015-aws", "6.8.0-1015.16", "linux-signed-aws", "6.8.0-1015.16")])
        r = self.check("released", "6.8.0-58.60", host)
        self.assertEqual(r.verdict, t.UNKNOWN)
        self.assertTrue(r.notes)

    def test_version_from_dpkg_when_no_signature(self):
        r = self.check("released", "6.8.0-40.40", FakeHost(sig=None))
        self.assertEqual(r.verdict, t.FIXED)
        self.assertEqual(r.kernel.version_from, "dpkg")


class Flavours(unittest.TestCase):
    def test_newer_image_of_another_flavour_is_not_a_reboot_target(self):
        # arm64-style: generic and generic-64k share the source package
        host = FakeHost(uname="6.8.0-45-generic", packages=[
            NOBLE_IMAGE,
            t.Pkg("linux-image-6.8.0-58-generic-64k", "6.8.0-58.60", "linux-signed", "6.8.0-58.60")])
        r = report([entry("linux", "noble", "released", "6.8.0-58.60")], host)
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(r.kernel.installed, ["6.8.0-45.45"])

    def test_same_flavour_newer_image_still_means_reboot(self):
        host = FakeHost(packages=[
            NOBLE_IMAGE, t.Pkg("linux-image-6.8.0-58-generic", "6.8.0-58.60", "linux-signed", "6.8.0-58.60")])
        r = report([entry("linux", "noble", "released", "6.8.0-58.60")], host)
        self.assertEqual(r.verdict, t.REBOOT_REQUIRED)

    def test_64k_running_ignores_plain_generic_images(self):
        host = FakeHost(uname="6.8.0-45-generic-64k", sig="Ubuntu 6.8.0-45.45-generic-64k 6.8.12", packages=[
            t.Pkg("linux-image-6.8.0-45-generic-64k", "6.8.0-45.45", "linux-signed", "6.8.0-45.45"),
            t.Pkg("linux-image-6.8.0-58-generic", "6.8.0-58.60", "linux-signed", "6.8.0-58.60")])
        r = report([entry("linux", "noble", "released", "6.8.0-58.60")], host)
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)


class CanonicalTables(unittest.TestCase):
    """Numbers copied from Canonical's published tables, checked 2026-12-09.

    CVE-2026-98432 post (2 Nov 2026): jammy 5.15.0-203.213, noble 6.8.0-149.149,
    resolute 7.0.0-43.43, stonking 7.3.0-10.10.
    CVE-2026-31431 post (30 Apr 2026): noble 6.8.0-117.117, resolute not affected.
    """

    def run_on(self, codename, running, fixed, extra=()):
        image = t.Pkg(f"linux-image-{running.split('-')[0]}-{running.split('-')[1].split('.')[0]}-generic",
                      running, "linux-signed", running)
        host = FakeHost(codename=codename, packages=[image, *extra], uname=image.name[len("linux-image-"):],
                        sig=f"Ubuntu {running}-generic x")
        return report([entry("linux", codename, "released", fixed)], host, codename=codename)

    def test_noble_149(self):
        self.assertEqual(self.run_on("noble", "6.8.0-151.151", "6.8.0-149.149").verdict, t.FIXED)
        self.assertEqual(self.run_on("noble", "6.8.0-149.149", "6.8.0-149.149").verdict, t.FIXED)
        self.assertEqual(self.run_on("noble", "6.8.0-148.148", "6.8.0-149.149").verdict, t.UPDATE_AVAILABLE)

    def test_jammy_and_resolute_and_stonking(self):
        self.assertEqual(self.run_on("jammy", "5.15.0-202.212", "5.15.0-203.213").verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(self.run_on("resolute", "7.0.0-43.43", "7.0.0-43.43").verdict, t.FIXED)
        self.assertEqual(self.run_on("resolute", "7.0.0-42.42", "7.0.0-43.43").verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(self.run_on("stonking", "7.3.0-10.10", "7.3.0-10.10").verdict, t.FIXED)

    def test_copy_fail_noble(self):
        self.assertEqual(self.run_on("noble", "6.8.0-116.116", "6.8.0-117.117").verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(self.run_on("noble", "6.8.0-117.117", "6.8.0-117.117").verdict, t.FIXED)

    def test_copy_fail_resolute_not_affected(self):
        host = FakeHost(codename="resolute", sig="Ubuntu 7.0.0-43.43-generic x", uname="7.0.0-43-generic",
                        packages=[t.Pkg("linux-image-7.0.0-43-generic", "7.0.0-43.43", "linux-signed", "7.0.0-43.43")])
        r = report([entry("linux", "resolute", "not-affected", "")], host, codename="resolute")
        self.assertEqual(r.verdict, t.NOT_AFFECTED)


class KernelLines(unittest.TestCase):
    """A bigger version number must never be read as 'fixed' just because it is bigger.

    On noble the 6.8 kernel is source `linux`; the 6.17 HWE kernel is `linux-hwe-6.17`. Canonical's
    Copy Fail table lists both: 6.8.0-117.117 and 6.17.0-29.29~24.04.1.
    """

    ENTRIES = [entry("linux", "noble", "released", "6.8.0-117.117"),
               entry("linux-hwe-6.17", "noble", "released", "6.17.0-29.29~24.04.1")]

    def hwe_host(self, version):
        abi = version.split("-")[1].split(".")[0]
        image = t.Pkg(f"linux-image-6.17.0-{abi}-generic", version, "linux-signed-hwe-6.17", version)
        return FakeHost(packages=[image], uname=f"6.17.0-{abi}-generic", sig=f"Ubuntu {version}-generic 6.17.1")

    def test_hwe_kernel_is_judged_against_its_own_entry(self):
        r = report(self.ENTRIES, self.hwe_host("6.17.0-20.20~24.04.1"), codename="noble")
        self.assertEqual([i.package for i in r.items], ["linux-hwe-6.17"])
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)

    def test_hwe_kernel_at_fixed_version(self):
        r = report(self.ENTRIES, self.hwe_host("6.17.0-29.29~24.04.1"), codename="noble")
        self.assertEqual(r.verdict, t.FIXED)

    def test_hwe_kernel_with_only_the_base_entry_is_unknown(self):
        r = report(self.ENTRIES[:1], self.hwe_host("6.17.0-40.40~24.04.1"), codename="noble")
        self.assertEqual(r.verdict, t.UNKNOWN)

    def test_different_kernel_line_under_same_source_name_is_unknown(self):
        host = FakeHost(sig="Ubuntu 6.17.0-40.40-generic 6.17.1", uname="6.8.0-45-generic")
        r = report([entry("linux", "noble", "released", "6.8.0-117.117")], host)
        self.assertEqual(r.verdict, t.UNKNOWN)
        self.assertIn("can't be compared", r.items[0].message)

    def test_older_kernel_with_bigger_abi_number_in_another_line(self):
        # 6.8.0-151 is newer than 6.8.0-117, but 5.15.0-999 is not newer than 6.8.0-117
        host = FakeHost(sig="Ubuntu 5.15.0-999.999-generic 5.15.1", uname="5.15.0-999-generic")
        r = report([entry("linux", "noble", "released", "6.8.0-117.117")], host)
        self.assertEqual(r.verdict, t.UNKNOWN)


class Display(unittest.TestCase):
    """Things the first real-server run showed were noisy or unsafe to print."""

    LONG = ("cengizcan> Drop incoming IPv4 TCP packets with IPv4 header options using your host firewall "
            "until a fixed kernel is installed.\n\u2800\nNormal IPv4 TCP traffic keeps working; only TCP connections "
            "that use IPv4 header options will fail.\n\u2800\n- Covers traffic to the host itself (including loopback), "
            "but containers or guests with separate network namespaces need the rule applied inside each namespace.\n"
            "- Blocks remote network attempts, but local processes can still set IPv4 socket options, so this "
            "reduces exposure only.")

    def test_plain_strips_controls_and_blank_braille(self):
        self.assertEqual(t.plain("a\x1b[31mred\x1b[0m\u2800b\x00c"), "a [31mred [0m b c")
        self.assertEqual(t.plain(None), "")
        self.assertEqual(t.plain("  one \n two\t three "), "one two three")

    def test_plain_cuts_between_words(self):
        out = t.plain(self.LONG, limit=200)
        self.assertIn("(cut, the tracker page has the rest)", out)
        body = out.split(" ... (cut")[0]
        full = t.plain(self.LONG)
        self.assertTrue(full.startswith(body))
        self.assertIn(full[len(body)], " ;.,")   # cut between words, never inside one
        self.assertLessEqual(len(body), 200)
        self.assertNotIn("\u2800", out)

    def test_plain_leaves_short_text_alone(self):
        self.assertEqual(t.plain("short text.", limit=200), "short text.")

    def test_tracker_mitigation_hidden_once_fixed(self):
        d = data(entry("linux", "noble", "released", "6.8.0-40.40"))
        d["mitigation"] = self.LONG
        text = t.render_text(t.build_report("CVE-2026-0001", d, FakeHost(), "noble", "Ubuntu"))
        self.assertNotIn("tracker says about mitigation", text)

    def test_tracker_mitigation_shown_cleaned_while_open(self):
        d = data(entry("linux", "noble", "needed", ""))
        d["mitigation"] = "Do this \x1b[2Jfirst.\u2800 Then that."
        text = t.render_text(t.build_report("CVE-2026-0001", d, FakeHost(), "noble", "Ubuntu"))
        self.assertIn("Do this [2Jfirst. Then that.", text)
        self.assertNotIn("\x1b", text)

    def test_control_characters_in_status_and_description_are_removed(self):
        r = report([entry("linux", "noble", "weird\x1b[1mstatus", "")])
        self.assertNotIn("\x1b", r.items[0].message)
        self.assertNotIn("\x1b", r.items[0].status)

    SYSFS_PROFILE = {"sysfs": [{"path": "/x/nested", "exposed_values": ["1", "Y"]}],
                     "applied_if_exists": ["/x/nested.conf"], "undo_note": "UNDO-HINT", "notes": ["NOTE-LINE"]}

    def test_no_mitigation_section_when_fixed_and_nothing_applied(self):
        r = report([entry("linux", "noble", "released", "6.8.0-40.40")], profile=self.SYSFS_PROFILE)
        text = t.render_text(r)
        self.assertNotIn("Mitigation check", text)
        self.assertNotIn("UNDO-HINT", text)

    def test_undo_hint_only_when_the_mitigation_file_exists(self):
        host = FakeHost(files={"/x/nested.conf": "options kvm_intel nested=0"})
        r = report([entry("linux", "noble", "released", "6.8.0-40.40")], host, profile=self.SYSFS_PROFILE)
        self.assertEqual(r.mitigation.applied_files, ["/x/nested.conf"])
        text = t.render_text(r)
        self.assertIn("Mitigation check", text)
        self.assertIn("UNDO-HINT", text)

    def test_section_shown_while_unfixed_even_if_nothing_applied(self):
        r = report([entry("linux", "noble", "needed", "")], profile=self.SYSFS_PROFILE)
        self.assertIn("Mitigation check", t.render_text(r))

    def test_section_shown_when_module_was_asked_for(self):
        r = report([entry("linux", "noble", "released", "6.8.0-40.40")], module="foo")
        self.assertIn("Mitigation check (kernel module foo)", t.render_text(r))

    def test_real_server_copy_fail_case(self):
        """Data from the first real run (Ubuntu 24.04.5, kernel 6.8.0-151), 2026-12-09."""
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        conf = Path(tmp, "disable-algif_aead.conf")
        conf.write_text("# Disable algif_aead module due to CVE-2026-31431 (AKA copy.fail)\n"
                        "# This will likely be re-enabled in a subsequent update once an updated\n"
                        "# kernel has been deployed.\n"
                        "# Blacklisting the module isn't sufficient, we need to do as below:\n"
                        "install algif_aead /bin/false\n")
        host = FakeHost(uname="6.8.0-151-generic", sig="Ubuntu 6.8.0-151.151-generic 6.8.12", modules=set(),
                        modprobe_dirs=[tmp], owners={str(conf): "kmod"}, packages=[
            t.Pkg("linux-image-6.8.0-147-generic", "6.8.0-147.147", "linux-signed", "6.8.0-147.147"),
            t.Pkg("linux-image-6.8.0-151-generic", "6.8.0-151.151", "linux-signed", "6.8.0-151.151")])
        d = data(entry("linux", "noble", "released", "6.8.0-117.117"))
        d["mitigation"] = "Please see the following link for mitigation information: https://ubuntu.com/blog/x"
        profile = t.load_profiles()["CVE-2026-31431"]
        r = t.build_report("CVE-2026-31431", d, host, "noble", "Ubuntu 24.04.5 LTS", profile=profile)
        text = t.render_text(r)
        self.assertEqual(r.verdict, t.FIXED)
        self.assertIn(f"{conf}:5  install algif_aead /bin/false  [owned by package kmod]", text)
        self.assertIn(f"sudo sed -i 's/^/#/' {conf} && sudo reboot", text)
        self.assertNotIn("tracker says about mitigation", text)
        self.assertNotIn("sudo rm", text)


class OddTrackerData(unittest.TestCase):
    """The tracker is a web service: whatever it sends, the tool must answer or fail politely, not crash."""

    def build(self, data_):
        return t.build_report("CVE-2026-0001", data_, FakeHost(), "noble", "Ubuntu 24.04 LTS")

    def test_shapes_that_should_not_raise(self):
        weird = [
            {}, {"packages": None}, {"packages": "linux"}, {"packages": [None, 1, "x"]},
            {"packages": [{}]}, {"packages": [{"name": None, "statuses": None}]},
            {"packages": [{"name": 7, "statuses": "no"}]},
            {"packages": [{"name": "linux", "statuses": [None, "x", {}]}]},
            {"packages": [{"name": "linux", "statuses": [{"release_codename": "noble"}]}]},
            {"packages": [{"name": "linux", "statuses": [{"release_codename": "noble", "status": None,
                                                           "description": 5, "pocket": ["a"]}]}]},
            {"packages": [entry("linux", "noble", "released", "6.8.0-45.45")], "mitigation": 12, "priority": {"a": 1}},
        ]
        for w in weird:
            r = self.build(w)
            t.render_text(r)
            json.dumps(__import__("dataclasses").asdict(r))
            self.assertIn(r.verdict, t.RANK)

    def test_several_statuses_for_one_release_adds_a_note(self):
        e = entry("linux", "noble", "released", "6.8.0-40.40")
        e["statuses"].append({"release_codename": "noble", "status": "released", "description": "6.8.0-99.99",
                              "pocket": "esm-infra"})
        r = self.build(data(e))
        self.assertTrue(any("several statuses" in n for n in r.notes))
        self.assertEqual(r.items[0].fixed, "6.8.0-40.40")

    def test_json_output_with_mitigation_serialises(self):
        host = FakeHost(files={"/x/nested": "Y"}, modules=set())
        profile = {"module": "algif_aead", "sysfs": [{"path": "/x/nested", "exposed_values": ["Y"]}]}
        r = report([entry("linux", "noble", "needed", "")], host, profile=profile)
        out = json.loads(json.dumps(__import__("dataclasses").asdict(r)))
        self.assertTrue(out["mitigation"]["sysfs"][0]["exposed"])

    def test_non_object_response_is_an_error(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()):
            code = t.main(["CVE-2026-0001"], host=FakeHost(), fetch=lambda c, to: ["not", "a", "dict"], out=buf)
        self.assertEqual(code, 2)


class Packages(unittest.TestCase):
    def check(self, installed, status="released", fixed="3.0.13-0ubuntu3.4"):
        host = FakeHost(packages=[t.Pkg("libssl3t64", installed, "openssl", installed),
                                  t.Pkg("openssl", installed, "openssl", installed)])
        return report([entry("openssl", "noble", status, fixed), entry("other", "noble", "released", "1.0")], host)

    def test_old_needs_update(self):
        r = self.check("3.0.13-0ubuntu3.1")
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(r.not_installed, ["other"])

    def test_new_is_fixed(self):
        self.assertEqual(self.check("3.0.13-0ubuntu3.4").verdict, t.FIXED)
        self.assertEqual(self.check("3.0.13-0ubuntu3.9").verdict, t.FIXED)

    def test_open(self):
        self.assertEqual(self.check("3.0.13-0ubuntu3.1", "needed", "").verdict, t.NO_FIX_YET)

    def test_nothing_installed(self):
        host = FakeHost(packages=[])
        r = report([entry("openssl", "noble", "released", "3.0.13-0ubuntu3.4")], host)
        self.assertEqual(r.verdict, t.NOT_AFFECTED)

    def test_worst_verdict_wins(self):
        host = FakeHost(packages=[t.Pkg("curl", "8.5.0-2", "curl", "8.5.0-2"),
                                  t.Pkg("openssl", "3.0.1-1", "openssl", "3.0.1-1")])
        r = report([entry("curl", "noble", "released", "8.5.0-2"), entry("openssl", "noble", "needed", "")], host)
        self.assertEqual(r.verdict, t.NO_FIX_YET)

    def test_no_packages_listed(self):
        self.assertEqual(report([]).verdict, t.UNKNOWN)

    def test_lowest_binary_version_counts(self):
        host = FakeHost(packages=[t.Pkg("a", "2.0-1", "src", "2.0-1"), t.Pkg("b", "1.0-1", "src", "1.0-1")])
        self.assertEqual(report([entry("src", "noble", "released", "1.5-1")], host).verdict, t.UPDATE_AVAILABLE)


class Mitigation(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def conf(self, name, text):
        Path(self.dir, name).write_text(text)
        return str(Path(self.dir, name))

    def rules(self, module="algif_aead"):
        return FakeHost(modprobe_dirs=[self.dir]).modprobe_rules(module)

    def test_install_override_blocks(self):
        self.conf("a.conf", "install algif_aead /bin/false\n")
        (rule,) = self.rules()
        self.assertTrue(rule["hard_block"])
        self.assertEqual(rule["line"], 1)

    def test_line_number_counts_blank_lines(self):
        self.conf("a.conf", "\n\n# note\ninstall algif_aead /bin/false\n")
        self.assertEqual(self.rules()[0]["line"], 4)

    def test_comment_is_ignored(self):
        self.conf("a.conf", "#install algif_aead /bin/false\n")
        self.assertEqual(self.rules(), [])

    def test_blacklist_is_weaker(self):
        self.conf("a.conf", "blacklist algif_aead\n")
        (rule,) = self.rules()
        self.assertFalse(rule["hard_block"])

    def test_dash_and_underscore_match(self):
        self.conf("a.conf", "install algif-aead /bin/true\n")
        self.assertEqual(len(self.rules()), 1)

    def test_other_modules_and_real_install_commands(self):
        self.conf("a.conf", "install other /bin/false\ninstall algif_aead /sbin/modprobe --ignore-install algif_aead\n")
        (rule,) = self.rules()
        self.assertFalse(rule["hard_block"])

    COPY_FAIL = {"module": "algif_aead", "source": "https://example.invalid",
                 "apply": ["do-it"], "notes": ["careful"], "fixed_note": "fix is running",
                 "unfixed_note": "stopgap"}

    def copy_fail(self, status, desc, owner=None, modules=None):
        path = self.conf("disable-algif_aead.conf", "# a\n# b\ninstall algif_aead /bin/false\n")
        host = FakeHost(modules=modules if modules is not None else set(), modprobe_dirs=[self.dir],
                        owners={path: owner} if owner else {})
        r = report([entry("linux", "noble", status, desc)], host, profile=self.COPY_FAIL)
        return r, path

    def test_package_owned_file_gets_canonicals_sed_advice(self):
        r, path = self.copy_fail("released", "6.8.0-40.40", owner="kmod")
        text = t.render_text(r)
        self.assertEqual(r.mitigation.state, "blocked")
        self.assertIn("owned by package kmod", text)
        self.assertIn(f"sudo sed -i 's/^/#/' {path}", text)
        self.assertIn("fix is running", text)
        self.assertNotIn("sudo rm", text)
        self.assertNotIn("do-it", text)

    def test_hand_made_file_gets_rm_advice(self):
        r, path = self.copy_fail("released", "6.8.0-40.40")
        text = t.render_text(r)
        self.assertIn("not from a package", text)
        self.assertIn(f"sudo rm {path}", text)
        self.assertNotIn("sed -i", text)

    def test_no_lift_advice_while_unfixed(self):
        r, _ = self.copy_fail("released", "6.8.0-58.60", owner="kmod")
        text = t.render_text(r)
        self.assertNotIn("sed -i", text)
        self.assertNotIn("sudo rm", text)
        self.assertIn("stopgap", text)

    def test_stopgap_shown_when_not_blocked(self):
        host = FakeHost(modules=set(), modprobe_dirs=[self.dir])
        r = report([entry("linux", "noble", "needed", "")], host, profile=self.COPY_FAIL)
        text = t.render_text(r)
        self.assertIn("do-it", text)
        self.assertIn("this tool doesn't run it", text)

    def test_loaded_module_is_reported(self):
        r, _ = self.copy_fail("released", "6.8.0-40.40", modules={"algif_aead"})
        self.assertTrue(r.mitigation.loaded)

    def test_module_flag_without_profile(self):
        host = FakeHost(modules=set(), modprobe_dirs=[self.dir])
        r = report([entry("linux", "noble", "released", "6.8.0-40.40")], host, module="foo")
        self.assertEqual((r.mitigation.module, r.mitigation.state, r.mitigation.loaded), ("foo", "not-blocked", False))
        self.assertNotIn("sudo", t.render_text(r).split("Mitigation check")[1].split("reboot-required")[0])

    def test_sysfs_checks(self):
        profile = {"sysfs": [{"path": "/x/kvm_intel/nested", "exposed_values": ["1", "Y"]},
                             {"path": "/x/kvm_amd/nested", "exposed_values": ["1", "Y"]}],
                   "unfixed_note": "turn nesting off"}
        host = FakeHost(files={"/x/kvm_intel/nested": "Y"})
        r = report([entry("linux", "noble", "needed", "")], host, profile=profile)
        by_path = {s["path"]: s["exposed"] for s in r.mitigation.sysfs}
        self.assertEqual(by_path, {"/x/kvm_intel/nested": True, "/x/kvm_amd/nested": None})
        text = t.render_text(r)
        self.assertIn("exposed", text)
        self.assertIn("not present", text)
        host = FakeHost(files={"/x/kvm_intel/nested": "N"})
        r = report([entry("linux", "noble", "needed", "")], host, profile=profile)
        self.assertFalse(r.mitigation.sysfs[0]["exposed"])

    def test_shipped_profiles(self):
        profiles = t.load_profiles()
        copy_fail = profiles["CVE-2026-31431"]
        self.assertEqual(copy_fail["module"], "algif_aead")
        januscape = profiles["CVE-2026-53359"]
        self.assertEqual({s["path"] for s in januscape["sysfs"]},
                         {"/sys/module/kvm_intel/parameters/nested", "/sys/module/kvm_amd/parameters/nested"})
        for p in profiles.values():
            self.assertTrue(p["source"].startswith("https://ubuntu.com/"))
            self.assertRegex(p["checked"], r"^\d{4}-\d\d-\d\d$")


class Livepatch(unittest.TestCase):
    def test_mention_is_shown_but_verdict_stays(self):
        host = FakeHost(livepatch=("ok", "kernel: 6.8.0-45\n  - CVE-2026-0001 patched: true\n"))
        r = report([entry("linux", "noble", "released", "6.8.0-58.60")], host)
        self.assertEqual(r.verdict, t.UPDATE_AVAILABLE)
        self.assertEqual(len(r.livepatch_lines), 1)
        self.assertTrue(any("Livepatch" in n for n in r.notes))


class TrackerText(unittest.TestCase):
    def test_tracker_mitigation_field_is_shown(self):
        d = data(entry("linux", "noble", "needed", ""))
        d["mitigation"] = "Disable the module."
        r = t.build_report("CVE-2026-0001", d, FakeHost(), "noble", "Ubuntu")
        self.assertIn("Disable the module.", t.render_text(r))

    def test_null_mitigation_is_fine(self):
        d = data(entry("linux", "noble", "needed", ""))
        d["mitigation"] = None
        r = t.build_report("CVE-2026-0001", d, FakeHost(), "noble", "Ubuntu")
        self.assertNotIn("tracker says about mitigation", t.render_text(r))


class Cli(unittest.TestCase):
    def run_main(self, argv, host=None, fetch=None):
        buf = io.StringIO()
        with contextlib.redirect_stderr(io.StringIO()):
            code = t.main(argv, host=host or FakeHost(), fetch=fetch, out=buf)
        return code, buf.getvalue()

    def serve(self, status="released", desc="6.8.0-58.60"):
        return lambda cve, timeout: data(entry("linux", "noble", status, desc))

    def test_exit_codes(self):
        for status, desc, want in [("released", "6.8.0-40.40", 0), ("released", "6.8.0-58.60", 10),
                                   ("needed", "", 12), ("not-affected", "", 0), ("released", "", 20)]:
            code, _ = self.run_main(["CVE-2026-0001"], fetch=self.serve(status, desc))
            self.assertEqual(code, want, (status, desc))

    def test_json_fields(self):
        _, out = self.run_main(["CVE-2026-0001", "--json"], fetch=self.serve())
        got = json.loads(out)
        for key in ("cve", "verdict", "items", "codename", "kernel", "reboot_flag", "livepatch", "tool_version"):
            self.assertIn(key, got)
        self.assertEqual(got["verdict"], "UPDATE_AVAILABLE")

    def test_bad_input(self):
        self.assertEqual(self.run_main(["not-a-cve"])[0], 2)
        self.assertEqual(self.run_main([])[0], 2)

    def test_lowercase_id(self):
        code, out = self.run_main(["cve-2026-0001"], fetch=self.serve("released", "6.8.0-40.40"))
        self.assertEqual(code, 0)
        self.assertIn("CVE-2026-0001", out)

    def test_not_tracked(self):
        def fetch(cve, timeout):
            raise t.NotTracked(cve)
        code, out = self.run_main(["CVE-2026-0001"], fetch=fetch)
        self.assertEqual(code, 20)
        self.assertIn("404", out)

    def test_network_down(self):
        def fetch(cve, timeout):
            raise urllib.error.URLError("down")
        self.assertEqual(self.run_main(["CVE-2026-0001"], fetch=fetch)[0], 2)

    def test_tracker_outage_is_exit_2(self):
        def fetch(cve, timeout):
            raise urllib.error.HTTPError("https://ubuntu.com", 503, "Service Unavailable", {}, None)
        code, _ = self.run_main(["CVE-2026-0001"], fetch=fetch)
        self.assertEqual(code, 2)

    def test_not_ubuntu(self):
        class Debian(FakeHost):
            def os_release(self):
                return {"ID": "debian", "VERSION_CODENAME": "bookworm"}
        self.assertEqual(self.run_main(["CVE-2026-0001"], host=Debian(), fetch=self.serve())[0], 2)
        code, _ = self.run_main(["CVE-2026-0001", "--codename", "noble"], host=Debian(), fetch=self.serve())
        self.assertIn(code, (0, 10, 11, 12, 20))

    def test_save_and_offline(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "saved.json")
        self.run_main(["CVE-2026-0001", "--save-json", path], fetch=self.serve())

        def no_network(cve, timeout):
            raise AssertionError("network used")
        self.assertEqual(self.run_main(["CVE-2026-0001", "--offline-json", path], fetch=no_network)[0], 10)

    def test_facts(self):
        code, out = self.run_main(["--facts"])
        got = json.loads(out)
        self.assertEqual((code, got["codename"], got["kernel"]["version"]), (0, "noble", "6.8.0-45.45"))

    def test_text_output(self):
        _, out = self.run_main(["CVE-2026-0001"], fetch=self.serve())
        self.assertIn("RESULT: UPDATE_AVAILABLE", out)
        self.assertIn("6.8.0-58.60", out)
        self.assertIn("(security)", out)
        self.assertIn("ubuntu.com/security/CVE-2026-0001", out)

    def test_debug(self):
        _, out = self.run_main(["CVE-2026-0001", "--debug"], fetch=self.serve())
        self.assertIn("--- debug ---", out)
        self.assertIn("raw statuses for linux", out)


@unittest.skipUnless(os.environ.get("UCT_LIVE") == "1", "set UCT_LIVE=1 to talk to the real tracker")
class Live(unittest.TestCase):
    def test_record_has_the_shape_we_read(self):
        rec = t.fetch_cve("CVE-2024-3094", 30)
        self.assertTrue(rec["packages"])
        first = rec["packages"][0]
        self.assertIn("name", first)
        st = first["statuses"][0]
        self.assertTrue("release_codename" in st or "release" in st)
        self.assertIn("status", st)

    def test_unknown_cve_is_a_404(self):
        with self.assertRaises(t.NotTracked):
            t.fetch_cve("CVE-1999-0000", 30)


if __name__ == "__main__":
    unittest.main()
