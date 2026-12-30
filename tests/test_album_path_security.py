import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from app.core.album_fs import resolve_album_paths


class AlbumPathSecurityTests(unittest.TestCase):
    def test_resolve_album_paths_stays_within_root_for_safe_inputs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            original_dir, thumb_dir = resolve_album_paths(tmpdir, "travel", "trip_2026")
            base = Path(tmpdir).resolve()
            original_dir.relative_to(base)
            thumb_dir.relative_to(base)
            self.assertTrue(original_dir.exists())
            self.assertTrue(thumb_dir.exists())

    def test_resolve_album_paths_rejects_traversal_segments(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(HTTPException):
                resolve_album_paths(tmpdir, "..", "safe")
            with self.assertRaises(HTTPException):
                resolve_album_paths(tmpdir, "travel", "../../etc")
            with self.assertRaises(HTTPException):
                resolve_album_paths(tmpdir, "travel", "..%2f..%2fetc")
            with self.assertRaises(HTTPException):
                resolve_album_paths(tmpdir, "travel", "a/b")


if __name__ == "__main__":
    unittest.main()
