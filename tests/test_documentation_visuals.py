"""Offline regression checks for visual provenance, bounds and Wiki asset pins."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("current_visuals", ROOT / "tools/render_current_visuals.py")
visuals = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(visuals)


# CI explicitly identifies the extracted source distribution; missing inputs
# alone must never turn a broken checkout into a successful skip.
SDIST = os.environ.get("MEGALODON_DOCS_SDIST") == "1"


class DocumentationDistributionBoundary(unittest.TestCase):
    def test_source_distribution_has_declared_documentation_scope(self):
        if SDIST:
            self.assertTrue((ROOT / "PKG-INFO").is_file())
            for name in ("assets/docs", "assets/wiki", "docs/project-evolution.tsv",
                         "docs/cybersecurity-coverage.tsv"):
                self.assertFalse((ROOT / name).exists(), name)
            for name in ("README.md", "INSTALL.md", "UNINSTALL.md", "docs/wiki/visual-assets.md"):
                self.assertTrue((ROOT / name).is_file(), name)
        else:
            for name in (visuals.MANIFEST, "docs/project-evolution.tsv",
                         "docs/cybersecurity-coverage.tsv"):
                self.assertTrue((ROOT / name).is_file(), name)


@unittest.skipIf(SDIST and (ROOT / "PKG-INFO").is_file(),
                 "explicit extracted source-distribution job; public visual assets excluded")
class DocumentationVisuals(unittest.TestCase):
    def test_storage_edition_keeps_playback_and_capture_bytes(self):
        old = json.loads((ROOT / "assets/docs/visual-provenance-20261222-part-2.json").read_text())
        data = visuals.validate()
        current, archived = data["assets"], data["archived"]
        self.assertEqual({Path(name).stem for name in archived}, visuals.CAPTURES)
        for name, before in old["assets"].items():
            # A picture that left the tree keeps its record and names the commit that holds it.
            after = archived[name] if name in archived else current[name]
            if Path(name).name in visuals.REENCODED:
                self.assertLess(after["bytes"], before["bytes"])
                self.assertEqual(after["disposition"], "reencoded")
                for field in before.keys() - {"bytes", "sha256", "disposition"}:
                    self.assertEqual(after[field], before[field], name)
            elif Path(name).stem in visuals.CAPTURES:
                self.assertEqual(after["sha256"], before["sha256"], name)
                self.assertEqual(after["disposition"], "archived")
                self.assertRegex(after["held_by_commit"], r"^[0-9a-f]{40}$")
                self.assertTrue((ROOT / after["newer_view"]).is_file(), name)

    def test_full_manifest_matches_actual_inputs_and_images(self):
        data = visuals.validate()
        self.assertEqual(sum(r["disposition"] == "refreshed" for r in data["assets"].values()), 4)

    def test_manifest_and_evolution_catalog_cover_every_public_image(self):
        data = visuals.validate()
        evolution = {"assets/docs/project-evolution.png", "assets/docs/project-evolution-mobile.png"}
        actual = {path.relative_to(ROOT).as_posix()
                  for folder in ("assets/docs", "assets/wiki")
                  for path in (ROOT / folder).iterdir()
                  if path.suffix in {".png", ".gif"}}
        self.assertTrue(evolution.issubset(data["assets"]))
        self.assertEqual(actual, set(data["assets"]))

    def test_coverage_render_does_not_promote_historical_assessment(self):
        data = visuals.validate()
        self.assertEqual(data["coverage_counts"], {"Has": 16, "Partial / held": 16, "Should have": 4})
        # The owner approved two status changes on December 29. The other 34 rows keep
        # their December 17 basis, so the chart must not date all of them the same.
        self.assertEqual(data["coverage_assessed_on"], "2026-12-29")
        self.assertEqual(data["coverage_rows_assessed"], ["ID-06", "RC-04"])
        self.assertEqual(data["coverage_other_rows_assessed_on"], "2026-12-17")
        self.assertEqual(data["coverage_assessed_source"], "3cf3ba68a061ec0074ac45e69cd19c3634d6d1bc")
        self.assertEqual(data["coverage_other_rows_source"], "4f368b5e55eac02da049a1a2930e9e554f62beb7")
        self.assertEqual(data["rendered_on"], "2026-12-22")
        self.assertEqual(data["interface_captured_on"], "2026-12-22")
        self.assertEqual(data["interface_source"], "82c7c3579faecbb430df25a0cf163880384da08a")
        self.assertEqual(data["update_source"], "0a23b800bffc484f646acb30cefed652ba1e1716")
        self.assertEqual(data["source_basis"], "c430a545d643f5200def2ae86b3c301e20ebe116")
        self.assertFalse(data["benchmark_rerun"])
        self.assertEqual(data["benchmark_observed_on"], "2026-10-01")

    def test_original_browser_capture_bytes_stay_with_their_receipt(self):
        capture = json.loads((ROOT / "assets/docs/capture-provenance.json").read_text())
        for item in capture["captures"]:
            actual = hashlib.sha256((ROOT / "assets/docs" / item["file"]).read_bytes()).hexdigest()
            self.assertEqual(actual, item["sha256"])
        self.assertEqual(capture["candidate_sha"], "424d957472ad121becec635171bc281bec2de995")

    def test_animations_are_short_finite_and_have_static_alternatives(self):
        data = visuals.validate()
        for name, item in data["assets"].items():
            if name.endswith(".gif"):
                self.assertGreater(item["total_play_ms"], 0)
                self.assertLessEqual(item["total_play_ms"], 5000)
                self.assertNotEqual(item["loop_extension"], 0)
                self.assertIn(name[:-4] + ".png", data["assets"])

    def _copy_visual_inputs(self, target):
        data = json.loads((ROOT / visuals.MANIFEST).read_text())
        for name in {*data["inputs"], *data["assets"], visuals.MANIFEST,
                     *(record["newer_view"] for record in data["archived"].values())}:
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, path)

    def test_archived_image_that_returns_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._copy_visual_inputs(root)
            (root / "assets/docs/workspace-intel.png").write_bytes(b"back again")
            with self.assertRaisesRegex(ValueError, "Archived image is back"):
                visuals.validate(root)

    def test_changed_image_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._copy_visual_inputs(root)
            (root / "assets/docs/maintenance-lifecycle.png").write_bytes(b"wrong image")
            with self.assertRaisesRegex(ValueError, "Visual bytes changed"):
                visuals.validate(root)

    def test_changed_ledger_is_rejected_before_a_clean_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._copy_visual_inputs(root)
            with (root / "docs/cybersecurity-coverage.tsv").open("a") as stream:
                stream.write("Unexpected changed assessment\n")
            with self.assertRaisesRegex(ValueError, "Visual input changed"):
                visuals.validate(root)

    def test_animation_timing_is_read_from_bytes_not_trusted_from_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._copy_visual_inputs(root)
            path = root / visuals.MANIFEST
            data = json.loads(path.read_text())
            data["assets"]["assets/docs/maintenance-lifecycle.gif"]["total_play_ms"] = 1
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "Visual metadata changed"):
                visuals.validate(root)

    def test_wiki_refresh_uses_immutable_asset_commits(self):
        data = visuals.validate()
        refreshed = {name for name, r in data["assets"].items() if r["disposition"] == "refreshed"}
        urls = []
        for page in (ROOT / "docs/wiki").glob("*.md"):
            urls.extend(re.findall(r'https://raw\.githubusercontent\.com/bartytime4life/MEGALODON/([^/\s]+)/(assets/[^\s)"<>]+)', page.read_text()))
        matches = [(ref, name) for ref, name in urls if name in refreshed]
        self.assertEqual({name for _, name in matches}, refreshed)
        self.assertTrue(all(re.fullmatch(r"[0-9a-f]{40}", ref) for ref, _ in matches))
        self.assertEqual(len({ref for ref, _ in matches}), 1)
        self.assertTrue((ROOT / "docs/wiki/visual-assets.md").is_file())



@unittest.skipIf(SDIST and (ROOT / "PKG-INFO").is_file(), "documentation assets excluded")
class FieldGuideSources(unittest.TestCase):
    def test_diagrams_track_catalog_and_default_examples(self):
        from megalodon.config import DetectionSettings
        from megalodon.rule_catalog import ALL_RULE_IDS

        for renderer in ("render_documentation_motion.py", "render_signal_path.py"):
            source = (ROOT / "tools" / renderer).read_text()
            self.assertIn(f"{len(ALL_RULE_IDS)} catalog rule IDs", source)
        source = (ROOT / "tools/render_signal_path.py").read_text()
        settings = DetectionSettings()
        self.assertIn(f"{settings.syn_flood_threshold} SYN events in {settings.syn_flood_window_seconds} s", source)
        self.assertIn(f"{settings.port_scan_distinct_ports} distinct ports in {settings.port_scan_window_seconds} s", source)
        self.assertIn(f"Query length ≥ {settings.dns_query_length}", source)

    def test_operator_diagrams_have_labels_digests_and_pinned_wiki_references(self):
        from xml.etree import ElementTree

        guide = ROOT / "assets/docs"
        inventory = (guide / "README.md").read_text()
        wiki = "\n".join(page.read_text() for page in (ROOT / "docs/wiki").glob("*.md"))
        for name in ("guide", "updates", "evidence"):
            path = guide / "2026-12-23" / (name + ".svg")
            asset = path.read_bytes()
            self.assertIn(hashlib.sha256(asset).hexdigest(), inventory)
            svg = ElementTree.fromstring(asset)
            for tag in ("title", "desc"):
                self.assertTrue(svg.findtext("{http://www.w3.org/2000/svg}" + tag))
            self.assertRegex(wiki, r"/[0-9a-f]{40}/" + re.escape(path.relative_to(ROOT).as_posix()))

    def test_svg_sources_have_labels_and_documented_digests(self):
        from xml.etree import ElementTree

        guide = ROOT / "assets/docs"
        inventory = (guide / "README.md").read_text()
        for name in ("manual", "modes", "simulator", "stations"):
            asset = (guide / "2026-12-16" / (name + ".svg")).read_bytes()
            self.assertIn(hashlib.sha256(asset).hexdigest(), inventory)
            svg = ElementTree.fromstring(asset)
            for tag in ("title", "desc"):
                self.assertTrue(svg.findtext("{http://www.w3.org/2000/svg}" + tag))


if __name__ == "__main__":
    unittest.main()
