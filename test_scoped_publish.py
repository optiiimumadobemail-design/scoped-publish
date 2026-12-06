import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scoped_publish as sp  # noqa: E402

ROOT = "/public_html/site"


def make_site(base: Path, files: dict) -> Path:
    for rel, content in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return base


class RemoteRootTests(unittest.TestCase):
    def test_accepts_normal_root(self):
        self.assertEqual(sp.validate_remote_root("/public_html/site/"), ROOT)

    def test_rejects_unsafe_roots(self):
        for bad in ["", "public_html/site", "/", "/public_html", "/public_html/../etc"]:
            with self.assertRaises(sp.ScopeError, msg=bad):
                sp.validate_remote_root(bad)

    def test_safe_join_blocks_escape(self):
        for bad in ["../x", "/abs", "a/../../x", "a\\b", ""]:
            with self.assertRaises(sp.ScopeError, msg=bad):
                sp.safe_join(ROOT, bad)
        self.assertEqual(sp.safe_join(ROOT, "a/b.html"), ROOT + "/a/b.html")


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_publish_uploads_everything_and_writes_manifest(self):
        make_site(self.src, {"index.html": "hi", "css/a.css": "x"})
        backend = sp.MemoryBackend()
        plan = sp.publish(self.src, backend, ROOT)
        self.assertEqual(plan.upload, ["css/a.css", "index.html"])
        self.assertIn(ROOT + "/index.html", backend.files)
        self.assertIn(ROOT + "/" + sp.MANIFEST_NAME, backend.files)

    def test_second_publish_only_uploads_changes(self):
        make_site(self.src, {"index.html": "hi", "a.css": "x"})
        backend = sp.MemoryBackend()
        sp.publish(self.src, backend, ROOT)
        (self.src / "index.html").write_text("changed", encoding="utf-8")
        plan = sp.publish(self.src, backend, ROOT)
        self.assertEqual(plan.upload, ["index.html"])
        self.assertEqual(plan.unchanged, 1)

    def test_dry_run_changes_nothing(self):
        make_site(self.src, {"index.html": "hi"})
        backend = sp.MemoryBackend()
        plan = sp.publish(self.src, backend, ROOT, dry_run=True)
        self.assertEqual(plan.upload, ["index.html"])
        self.assertEqual(backend.files, {})

    def test_secrets_are_never_uploaded(self):
        make_site(self.src, {"index.html": "hi", ".env": "TOKEN=1", "k.pem": "x", "sub/.env.local": "y", ".git/config": "z"})
        backend = sp.MemoryBackend()
        sp.publish(self.src, backend, ROOT)
        uploaded = {p for p in backend.files if not p.endswith(sp.MANIFEST_NAME)}
        self.assertEqual(uploaded, {ROOT + "/index.html"})

    def test_prune_only_deletes_files_from_manifest(self):
        make_site(self.src, {"index.html": "hi", "old.html": "old"})
        backend = sp.MemoryBackend()
        sp.publish(self.src, backend, ROOT)
        backend.files[ROOT + "/foreign.txt"] = b"not ours"  # someone else's file
        (self.src / "old.html").unlink()
        plan = sp.publish(self.src, backend, ROOT, prune=True)
        self.assertEqual(plan.delete, ["old.html"])
        self.assertNotIn(ROOT + "/old.html", backend.files)
        self.assertIn(ROOT + "/foreign.txt", backend.files)

    def test_without_prune_old_files_stay_but_are_remembered(self):
        make_site(self.src, {"index.html": "hi", "old.html": "old"})
        backend = sp.MemoryBackend()
        sp.publish(self.src, backend, ROOT)
        (self.src / "old.html").unlink()
        sp.publish(self.src, backend, ROOT)
        self.assertIn(ROOT + "/old.html", backend.files)
        plan = sp.publish(self.src, backend, ROOT, prune=True)
        self.assertEqual(plan.delete, ["old.html"])

    def test_malicious_remote_manifest_is_rejected(self):
        make_site(self.src, {"index.html": "hi"})
        evil = json.dumps({"version": 1, "files": {"../../secret.txt": "abc"}}).encode()
        backend = sp.MemoryBackend({ROOT + "/" + sp.MANIFEST_NAME: evil, "/public_html/secret.txt": b"keep"})
        with self.assertRaises(sp.ScopeError):
            sp.publish(self.src, backend, ROOT, prune=True)
        self.assertIn("/public_html/secret.txt", backend.files)

    def test_corrupt_manifest_is_rejected(self):
        make_site(self.src, {"index.html": "hi"})
        backend = sp.MemoryBackend({ROOT + "/" + sp.MANIFEST_NAME: b"not json"})
        with self.assertRaises(sp.ScopeError):
            sp.publish(self.src, backend, ROOT)

    def test_empty_source_is_refused(self):
        with self.assertRaises(sp.ScopeError):
            sp.publish(self.src, sp.MemoryBackend(), ROOT)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks unsupported")
    def test_symlinks_are_refused(self):
        make_site(self.src, {"index.html": "hi"})
        try:
            os.symlink("/etc/hosts", self.src / "link.txt")
        except OSError:
            self.skipTest("cannot create symlink")
        with self.assertRaises(sp.ScopeError):
            sp.publish(self.src, sp.MemoryBackend(), ROOT)


class CliTests(unittest.TestCase):
    def test_offline_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_site(Path(tmp), {"index.html": "hi"})
            env = {k: v for k, v in os.environ.items() if not k.startswith("SCOPED_PUBLISH_")}
            old = dict(os.environ)
            os.environ.clear()
            os.environ.update(env)
            try:
                code = sp.main([tmp, "--remote-root", ROOT, "--dry-run"])
            finally:
                os.environ.clear()
                os.environ.update(old)
            self.assertEqual(code, 0)

    def test_bad_root_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_site(Path(tmp), {"index.html": "hi"})
            self.assertEqual(sp.main([tmp, "--remote-root", "/", "--dry-run"]), 1)


if __name__ == "__main__":
    unittest.main()
