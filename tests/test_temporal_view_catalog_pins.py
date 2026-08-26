"""Catalog pins bind temporal views to exact provider-owned semantics."""

from __future__ import annotations

import json
import shutil
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from copy import deepcopy
from dataclasses import replace
from importlib import import_module
from pathlib import Path
from typing import Any, cast

import pytest

from masugate.catalog import CatalogValidationError, load_bundle
from masugate.catalog.model import (
    BundleMode,
    PolicyBundle,
    PolicyCatalog,
    PolicyLayer,
    RequirementResolution,
    ResolutionKind,
    ViewRequirement,
)
from masugate.contracts import (
    GovernanceViewContract,
    ProviderIdentity,
    ReservationViewKind,
    ResourceSession,
)
from masugate.errors import ContractError
from masugate.model import TypeName
from masugate.provider_assembly import (
    CoordinationDomain,
    ProviderModule,
    assemble_provider_domain,
)

jsonschema: Any = import_module("jsonschema")

ROOT = Path(__file__).resolve().parents[1]
CATALOG_ROOT = ROOT / "src/masugate/catalog"
SCHEMA_PATH = CATALOG_ROOT / "schema/bundle.schema.json"
LEGACY_BUNDLE = CATALOG_ROOT / "reference"
SEMANTIC_DIGEST = "a" * 64
IDENTITY = ProviderIdentity(
    provider_id="masugate.event-history",
    implementation_version="event-history.postgres.v1",
    configuration_version="b" * 64,
)


def _manifest_view(raw: dict[str, object]) -> dict[str, object]:
    contracts = cast(dict[str, object], raw["contracts"])
    views = cast(list[object], contracts["views"])
    return cast(dict[str, object], views[0])


def _identity_payload(identity: ProviderIdentity = IDENTITY) -> dict[str, str]:
    return {
        "provider_id": identity.provider_id,
        "implementation_version": identity.implementation_version,
        "configuration_version": identity.configuration_version,
    }


def _pinned_manifest() -> dict[str, object]:
    raw = cast(
        dict[str, object],
        json.loads((LEGACY_BUNDLE / "bundle.json").read_text(encoding="utf-8")),
    )
    view = _manifest_view(raw)
    view["provider_identity"] = _identity_payload()
    view["semantic_contract_sha256"] = SEMANTIC_DIGEST
    return raw


def _write_bundle(tmp_path: Path, raw: dict[str, object]) -> Path:
    target = tmp_path / "bundle"
    shutil.copytree(LEGACY_BUNDLE, target)
    (target / "bundle.json").write_text(json.dumps(raw), encoding="utf-8")
    return target


def test_bundle_schema_preserves_legacy_views_and_requires_a_complete_pin_pair() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    legacy = json.loads((LEGACY_BUNDLE / "bundle.json").read_text(encoding="utf-8"))

    assert not tuple(validator.iter_errors(legacy))
    pinned = _pinned_manifest()
    assert not tuple(validator.iter_errors(pinned))

    missing_digest = deepcopy(pinned)
    del _manifest_view(missing_digest)["semantic_contract_sha256"]
    assert tuple(validator.iter_errors(missing_digest))

    missing_identity = deepcopy(pinned)
    del _manifest_view(missing_identity)["provider_identity"]
    assert tuple(validator.iter_errors(missing_identity))

    malformed_identity = deepcopy(pinned)
    identity = cast(dict[str, object], _manifest_view(malformed_identity)["provider_identity"])
    identity["configuration_version"] = "contains whitespace"
    assert tuple(validator.iter_errors(malformed_identity))

    uppercase_digest = deepcopy(pinned)
    _manifest_view(uppercase_digest)["semantic_contract_sha256"] = "A" * 64
    assert tuple(validator.iter_errors(uppercase_digest))


def test_loader_reads_strict_temporal_view_pins(tmp_path: Path) -> None:
    loaded = load_bundle(_write_bundle(tmp_path, _pinned_manifest()))

    assert loaded.views[0].provider_identity == IDENTITY
    assert loaded.views[0].semantic_contract_sha256 == SEMANTIC_DIGEST


@pytest.mark.parametrize("missing_field", ["provider_identity", "semantic_contract_sha256"])
def test_loader_rejects_an_incomplete_temporal_pin_pair(
    tmp_path: Path,
    missing_field: str,
) -> None:
    raw = _pinned_manifest()
    del _manifest_view(raw)[missing_field]

    with pytest.raises(CatalogValidationError, match="must be declared together"):
        load_bundle(_write_bundle(tmp_path, raw))


def test_loader_rejects_noncanonical_temporal_pin_values(tmp_path: Path) -> None:
    malformed_identity = _pinned_manifest()
    identity = cast(dict[str, object], _manifest_view(malformed_identity)["provider_identity"])
    identity["configuration_version"] = "contains whitespace"
    with pytest.raises(CatalogValidationError, match="configuration_version"):
        load_bundle(_write_bundle(tmp_path / "identity", malformed_identity))

    malformed_digest = _pinned_manifest()
    _manifest_view(malformed_digest)["semantic_contract_sha256"] = "A" * 64
    with pytest.raises(CatalogValidationError, match="semantic_contract_sha256"):
        load_bundle(_write_bundle(tmp_path / "digest", malformed_digest))


def test_existing_bundle_loads_with_unchanged_unpinned_view_contract() -> None:
    loaded = load_bundle(LEGACY_BUNDLE)

    assert loaded.digest == "1b01540515ed7209277b44ff388108269b3371e6dae90e13e4db0a63753a40b2"
    assert loaded.views[0].provider_identity is None
    assert loaded.views[0].semantic_contract_sha256 is None


class _Resource:
    @asynccontextmanager
    async def open_session(self, *, write: bool) -> AsyncIterator[ResourceSession]:
        del write
        yield cast(ResourceSession, object())


def _requirement(
    *,
    provider_identity: ProviderIdentity | None,
    semantic_contract_sha256: str | None,
) -> ViewRequirement:
    return ViewRequirement(
        name="history.transfer_attempt_count",
        argument_types=(TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.INT,
        owner="event-history",
        consistency="scoped-policy-state",
        max_latency_ms=50,
        bounded=True,
        reservation_kind=ReservationViewKind.UNSUPPORTED,
        resolution=RequirementResolution(
            kind=ResolutionKind.PROVIDER,
            capability="event-history",
        ),
        provider_identity=provider_identity,
        semantic_contract_sha256=semantic_contract_sha256,
    )


def _runtime_view(*, semantic_digest: str | None) -> GovernanceViewContract:
    return GovernanceViewContract(
        name="history.transfer_attempt_count",
        argument_types=(TypeName.STRING, TypeName.DURATION),
        return_type=TypeName.INT,
        owner="event-history",
        consistency="scoped-policy-state",
        max_latency_ms=50,
        bounded=True,
        scope_resolver=lambda arguments: f"history:team:{arguments[0]}",
        resolver=lambda session, arguments, scope: (0, 0),
        provider_identity=IDENTITY,
        semantic_digest=semantic_digest,
    )


def _catalog(requirement: ViewRequirement) -> PolicyCatalog:
    return PolicyCatalog(
        bundles=(
            PolicyBundle(
                schema_version=1,
                bundle_id="event-history-test",
                version="1.0.0",
                layer=PolicyLayer.OWNER,
                mode=BundleMode.CONFIGURABLE,
                principal_attributes={},
                effects=(),
                views=(requirement,),
                certified_inputs=(),
                policies=(),
                digest="0" * 64,
                root=Path("."),
            ),
        )
    )


def _module(view: GovernanceViewContract) -> ProviderModule:
    resource = _Resource()
    domain = CoordinationDomain("history.domain.v1", "config.v1", "scopes.v1", resource)
    return ProviderModule(
        module_id="event-history",
        identity=IDENTITY,
        domain=domain,
        scope_derivation_id="scopes.v1",
        views=(view,),
    )


def test_assembly_accepts_exact_temporal_provider_and_semantic_pins() -> None:
    requirement = _requirement(
        provider_identity=IDENTITY,
        semantic_contract_sha256=SEMANTIC_DIGEST,
    )

    assembly = assemble_provider_domain(
        _catalog(requirement),
        (_module(_runtime_view(semantic_digest=SEMANTIC_DIGEST)),),
    )

    assert assembly.registry.view(requirement.name).semantic_digest == SEMANTIC_DIGEST


@pytest.mark.parametrize("mutation", ["missing", "wrong-digest", "wrong-provider"])
def test_assembly_rejects_missing_or_wrong_temporal_pins(mutation: str) -> None:
    requirement = _requirement(
        provider_identity=IDENTITY,
        semantic_contract_sha256=SEMANTIC_DIGEST,
    )
    if mutation == "missing":
        requirement = replace(
            requirement,
            provider_identity=None,
            semantic_contract_sha256=None,
        )
    elif mutation == "wrong-digest":
        requirement = replace(requirement, semantic_contract_sha256="c" * 64)
    else:
        requirement = replace(
            requirement,
            provider_identity=replace(IDENTITY, configuration_version="d" * 64),
        )

    with pytest.raises(ContractError, match="conflicts with its catalog declaration"):
        assemble_provider_domain(
            _catalog(requirement),
            (_module(_runtime_view(semantic_digest=SEMANTIC_DIGEST)),),
        )


def test_assembly_preserves_legacy_unpinned_view_matching() -> None:
    requirement = _requirement(provider_identity=None, semantic_contract_sha256=None)

    assembly = assemble_provider_domain(
        _catalog(requirement),
        (_module(_runtime_view(semantic_digest=None)),),
    )

    assert assembly.registry.view(requirement.name).semantic_digest is None


def test_assembly_rejects_catalog_pins_for_a_runtime_without_semantic_identity() -> None:
    requirement = _requirement(
        provider_identity=IDENTITY,
        semantic_contract_sha256=SEMANTIC_DIGEST,
    )

    with pytest.raises(ContractError, match="conflicts with its catalog declaration"):
        assemble_provider_domain(
            _catalog(requirement),
            (_module(_runtime_view(semantic_digest=None)),),
        )


def test_temporal_view_contract_requires_provider_identity_for_its_digest() -> None:
    with pytest.raises(ValueError, match="requires a provider identity"):
        replace(
            _runtime_view(semantic_digest=None),
            semantic_digest=SEMANTIC_DIGEST,
            provider_identity=None,
        )


def test_temporal_view_contract_rejects_a_noncanonical_digest() -> None:
    with pytest.raises(ValueError, match="lowercase SHA-256"):
        replace(_runtime_view(semantic_digest=None), semantic_digest="A" * 64)
