"""Shared pytest fixtures for GAP v1.1 (M8) opaque-box E2E tests."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from .harness.gap_runner import GapNodeConfig, GapTestCluster, free_port, resolve_gap_bin
from .harness.mocks_federation import (
    MockNgcPeerServer,
    MockOidcJwksServer,
    MockRfc8693StsServer,
)
from .harness.mocks_vector import MockChromaServer, MockPgVectorServer, MockQdrantServer

DEV_SKELETON_KEY = "gap_dev_skeleton_key_01"


@pytest.fixture(scope="session")
def gap_bin() -> Path:
    """Session-scoped path to the `gap` binary (resolved once)."""
    return resolve_gap_bin(os.environ.get("GAP_BIN"), auto_build=True)


@pytest.fixture
def ephemeral_port() -> int:
    """Allocates a fresh loopback port on `127.0.0.1`."""
    return free_port()


@pytest.fixture
def mock_qdrant() -> Iterator[MockQdrantServer]:
    with MockQdrantServer() as srv:
        yield srv


@pytest.fixture
def mock_chroma() -> Iterator[MockChromaServer]:
    with MockChromaServer() as srv:
        yield srv


@pytest.fixture
def mock_pgvector() -> Iterator[MockPgVectorServer]:
    with MockPgVectorServer() as srv:
        yield srv


@pytest.fixture
def mock_sts() -> Iterator[MockRfc8693StsServer]:
    with MockRfc8693StsServer() as srv:
        yield srv


@pytest.fixture
def mock_ngc_peer() -> Iterator[MockNgcPeerServer]:
    with MockNgcPeerServer() as srv:
        yield srv


@pytest.fixture
def mock_oidc() -> Iterator[MockOidcJwksServer]:
    with MockOidcJwksServer() as srv:
        yield srv


@pytest.fixture
def cluster_factory(tmp_path: Path, gap_bin: Path):
    """Factory fixture launching isolated `GapTestCluster` nodes with guaranteed teardown."""
    created: list[GapTestCluster] = []

    def _make(
        config: GapNodeConfig | None = None,
        *,
        name: str = "node",
        start: bool = True,
        ready_endpoint: str = "/readyz",
    ) -> GapTestCluster:
        node_dir = tmp_path / name
        cluster = GapTestCluster(node_dir, config, gap_bin=gap_bin, auto_build=False)
        created.append(cluster)
        if start:
            cluster.start(wait=True, ready_endpoint=ready_endpoint)
        else:
            cluster.prepare()
        return cluster

    yield _make

    for cluster in reversed(created):
        cluster.stop()
