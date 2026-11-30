"""Tests for the uv.lock parser (src/parser/lockfile.py).

Covers: node extraction, edge direction (dependency -> dependent), the critical
root, version-matching verification (known vs unavailable), and unresolved /
missing-package handling. Uses the committed tests/fixtures/uv.lock for the
happy path and hand-written temp lockfiles for the failure paths.
"""

import os
import tempfile
import unittest

from src.parser.lockfile import parse_uv_lock
from src.models.dependency_graph import DependencyGraph

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "uv.lock")


def _write_temp_lock(text: str) -> str:
    fd, path = tempfile.mkstemp(suffix=".lock")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class TestUvLockParser(unittest.TestCase):
    def setUp(self):
        self._temp_files = []

    def tearDown(self):
        for p in self._temp_files:
            try:
                os.unlink(p)
            except OSError:
                pass

    def _temp(self, text: str) -> str:
        path = _write_temp_lock(text)
        self._temp_files.append(path)
        return path

    def test_parses_nodes(self):
        g = parse_uv_lock(FIXTURE)
        self.assertIsInstance(g, DependencyGraph)
        keys = set(g.get_nodes_list())
        self.assertEqual(keys, {
            ("alpha", "1.0.0"),
            ("beta", "2.0.0"),
            ("demo-app", "0.1.0"),
            ("gamma", "3.0.0"),
        })

    def test_edge_direction_dependency_to_dependent(self):
        """Edges must point dependency -> dependent (leaf -> toward root)."""
        g = parse_uv_lock(FIXTURE)
        edges = set(g.get_edges_list())
        # gamma is depended on by alpha and beta; alpha/beta are depended on by the root.
        self.assertIn((("gamma", "3.0.0"), ("alpha", "1.0.0")), edges)
        self.assertIn((("gamma", "3.0.0"), ("beta", "2.0.0")), edges)
        self.assertIn((("alpha", "1.0.0"), ("demo-app", "0.1.0")), edges)
        self.assertIn((("beta", "2.0.0"), ("demo-app", "0.1.0")), edges)
        # And the reverse direction must NOT exist (no dependent -> dependency).
        self.assertNotIn((("alpha", "1.0.0"), ("gamma", "3.0.0")), edges)
        self.assertNotIn((("demo-app", "0.1.0"), ("alpha", "1.0.0")), edges)
        self.assertEqual(len(edges), 4)

    def test_root_is_critical_and_named(self):
        g = parse_uv_lock(FIXTURE)
        self.assertTrue(g.nodes[("demo-app", "0.1.0")].is_critical)
        self.assertFalse(g.nodes[("gamma", "3.0.0")].is_critical)
        self.assertEqual(g.provenance.root, "demo-app")

    def test_clean_lock_is_known_with_provenance(self):
        g = parse_uv_lock(FIXTURE, tool="uv 0.12.17")
        self.assertEqual(g.edge_availability, "known")
        self.assertEqual(g.provenance.tool, "uv 0.12.17")
        self.assertEqual(g.provenance.package_count, 4)
        self.assertEqual(g.provenance.edge_count, 4)
        self.assertEqual(g.provenance.unresolved, [])
        self.assertEqual(g.provenance.source, "uv.lock")

    def test_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            parse_uv_lock("/nonexistent/path/uv.lock")

    def test_version_mismatch_is_unavailable(self):
        """A dependency referencing a version that no locked package provides
        must not be marked 'known' (version matching failed)."""
        lock = """
version = 1
requires-python = "==3.12.*"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [ { name = "dep", version = "9.9.9" } ]
[package.metadata]
requires-dist = [ { name = "dep", specifier = "==9.9.9" } ]
[[package]]
name = "dep"
version = "1.0.0"
"""
        g = parse_uv_lock(self._temp(lock))
        self.assertEqual(g.edge_availability, "unavailable")
        self.assertIn("app->dep@9.9.9", g.provenance.unresolved)

    def test_unresolved_dependency_is_unavailable(self):
        """A bare dependency on a package that is not in the lock at all."""
        lock = """
version = 1
requires-python = "==3.12.*"
[[package]]
name = "app"
version = "0.1.0"
dependencies = [ { name = "ghost" } ]
[package.metadata]
requires-dist = [ { name = "ghost", specifier = "*" } ]
"""
        g = parse_uv_lock(self._temp(lock))
        self.assertEqual(g.edge_availability, "unavailable")
        self.assertIn("app->ghost", g.provenance.unresolved)

    def test_edgeless_graph_is_unavailable(self):
        """A lock with packages but no edges (flat inventory) is unavailable."""
        lock = """
version = 1
requires-python = "==3.12.*"
[[package]]
name = "app"
version = "0.1.0"
[package.metadata]
requires-dist = []
[[package]]
name = "solo"
version = "1.0.0"
"""
        g = parse_uv_lock(self._temp(lock))
        self.assertEqual(g.edge_availability, "unavailable")
        self.assertEqual(len(g.get_edges_list()), 0)

    def test_no_packages_is_unavailable(self):
        lock = "version = 1\nrequires-python = \">=3.8\"\n"
        g = parse_uv_lock(self._temp(lock))
        self.assertEqual(g.edge_availability, "unavailable")
        self.assertEqual(len(g.get_nodes_list()), 0)

    def test_canonical_name_normalization(self):
        lock = """
version = 1
requires-python = "==3.12.*"
[[package]]
name = "My_Package"
version = "1.0"
dependencies = [ { name = "other-pkg" } ]
[[package]]
name = "Other.Pkg"
version = "2.0"
"""
        g = parse_uv_lock(self._temp(lock))
        # Both package names canonicalize (lowercase, -_-. collapsed to -).
        self.assertIn(("my-package", "1.0"), g.get_nodes_list())
        self.assertIn(("other-pkg", "2.0"), g.get_nodes_list())
        self.assertEqual(g.edge_availability, "known")


if __name__ == "__main__":
    unittest.main()
