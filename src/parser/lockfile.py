"""Parse a ``uv`` package-manager lockfile into a :class:`DependencyGraph`.

A ``uv.lock`` (produced by the ``uv`` package manager) is a package-manager-
native *resolved* dependency graph: it records the exact resolved version of
every package and the direct edges between them (each ``[[package]]`` lists the
packages it depends on). Unlike a flat ``requirements.txt`` — which lists
packages but encodes no edges — a lockfile is a legitimate **"known"** topology
source for risk scoring, and it carries provenance (the tool that produced it
and the resolution constraint).

Edge direction
--------------
A package's ``dependencies`` are the packages it *depends on*. We add edges
``dependency -> dependent`` (leaf -> toward the project root). This matches the
convention used by :func:`src.parser.parser.build_mock_graph` (e.g.
``requests -> system_core``) and the PHEI "leaf-to-critical-asset" path
semantics.

Topology availability
---------------------
``edge_availability`` is set to ``"known"`` only when the graph has at least
one edge **and** every dependency reference resolves to a locked package (version
matching verified). If any reference is unresolved or its version is ambiguous,
the graph is marked ``"unavailable"`` so that no score is fabricated downstream.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field

from src.models.dependency_graph import DependencyGraph, DependencyNode

_CANON = re.compile(r"[-_.]+")


def canonical_name(name: str) -> str:
    """PEP 503-lite canonicalization: collapse ``-``/``_``/``.`` runs, lowercase.

    This makes ``charset-normalizer`` / ``charset_normalizer`` / ``Charset.Normalizer``
    compare equal, so graph node keys line up with OSV-Scanner package names.
    """
    return _CANON.sub("-", name.strip()).lower()


@dataclass
class LockfileProvenance:
    """Provenance recorded for a graph extracted from a lockfile."""

    source: str = "uv.lock"
    tool: str = "uv"
    requires_python: str = ""
    package_count: int = 0
    edge_count: int = 0
    root: str = ""
    unresolved: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "tool": self.tool,
            "requires_python": self.requires_python,
            "package_count": self.package_count,
            "edge_count": self.edge_count,
            "root": self.root,
            "unresolved": list(self.unresolved),
        }


def _lookup_version(
    name: str, by_name: dict[str, list[dict]]
) -> str | None:
    """Return the locked version for ``name`` if unambiguous, else ``None``.

    A single-resolution (single-Python) lock has exactly one version per name.
    If a universal lock recorded several versions for the same name we cannot
    disambiguate without evaluating PEP 508 markers, so we return ``None``
    (and the caller marks the graph unavailable rather than guessing).
    """
    versions = by_name.get(name, [])
    if len(versions) == 1:
        return str(versions[0].get("version", ""))
    return None


def parse_uv_lock(
    file_path: str,
    tool: str = "uv",
    requires_python: str = "",
) -> DependencyGraph:
    """Parse a ``uv.lock`` file into a :class:`DependencyGraph`.

    Args:
        file_path: Path to the ``uv.lock`` file.
        tool: Tool identifier recorded in provenance (e.g. ``"uv 0.12.17"``).
        requires_python: Resolution constraint for provenance; defaults to the
            ``requires-python`` value read from the lockfile.

    Returns:
        A graph whose nodes are the locked packages (keyed by canonicalized
        package name + version) and whose edges are the resolved dependency
        relationships (``dependency -> dependent``). The project root (the
        package with ``[package.metadata].requires-dist``) is marked
        ``is_critical``.

    Raises:
        FileNotFoundError: if the lockfile does not exist.
        OSError: if the file cannot be read / is not valid TOML.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Lockfile not found: {file_path}")

    graph = DependencyGraph()

    try:
        with open(file_path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise OSError(f"Error reading lockfile '{file_path}': {e}") from e

    if not requires_python:
        requires_python = str(data.get("requires-python", ""))

    packages: list[dict] = data.get("package", [])

    if not packages:
        prov = LockfileProvenance(
            source=os.path.basename(file_path),
            tool=tool,
            requires_python=requires_python,
            unresolved=["<no packages in lockfile>"],
        )
        graph.edge_availability = "unavailable"
        graph.provenance = prov
        return graph

    # Index locked packages.
    by_name: dict[str, list[dict]] = {}
    for p in packages:
        name = canonical_name(p.get("name", ""))
        by_name.setdefault(name, []).append(p)

    # Identify the root (project) package: the one with requires-dist metadata.
    root_name: str | None = None
    for p in packages:
        if p.get("metadata", {}).get("requires-dist"):
            root_name = canonical_name(p.get("name", ""))
            break

    # 1. Add every locked package as a node.
    for p in packages:
        name = canonical_name(p.get("name", ""))
        version = str(p.get("version", ""))
        graph.add_node(DependencyNode(name, version, is_critical=(name == root_name)))

    # 2. Add edges: for each package P, for each dependency D of P,
    #    add edge  D -> P   (dependency -> dependent).
    unresolved: list[str] = []
    edges_added = 0
    for p in packages:
        dependent = canonical_name(p.get("name", ""))
        dependent_version = str(p.get("version", ""))
        for dep in p.get("dependencies", []):
            dep_name = canonical_name(dep.get("name", ""))
            # A dependency may carry an explicit version (universal lock) or be
            # bare and resolve to the single locked version of that name.
            dep_version = dep.get("version") or _lookup_version(dep_name, by_name)
            if dep_version is None:
                unresolved.append(f"{dependent}->{dep_name}")
                continue
            src_key = (dep_name, str(dep_version))
            if src_key not in graph.nodes:
                # Referenced but not itself locked -> cannot verify version match.
                unresolved.append(f"{dependent}->{dep_name}@{dep_version}")
                continue
            graph.add_edge(src_key, (dependent, dependent_version), weight=1.0)
            edges_added += 1

    prov = LockfileProvenance(
        source=os.path.basename(file_path),
        tool=tool,
        requires_python=requires_python,
        package_count=len(graph.nodes),
        edge_count=edges_added,
        root=root_name or "",
        unresolved=unresolved,
    )
    # "known" only when we have real edges and every reference resolved.
    graph.edge_availability = "known" if (edges_added > 0 and not unresolved) else "unavailable"
    graph.provenance = prov
    return graph
