"""The installed package supplies its own implementation and typing information."""

import inspect
import tomllib
from importlib.metadata import metadata
from importlib.resources import files
from pathlib import Path
from typing import get_type_hints

import pytest

import digestore


@pytest.mark.req("SP-DIGESTORE-21")
def test_package_has_no_runtime_dependencies():
    """Installing the library requires no external runtime package."""
    project = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with project.open("rb") as source:
        assert tomllib.load(source)["project"]["dependencies"] == []
    assert metadata("digestore").get_all("Requires-Dist", []) == []


@pytest.mark.req("SP-DIGESTORE-23")
def test_public_api_exports_type_information():
    """The package exports typed storage classes and includes its typing marker."""
    assert set(digestore.__all__) == {"Store", "PutResult", "NotFoundError", "DigestMismatchError"}
    assert files("digestore").joinpath("py.typed").is_file()
    assert get_type_hints(digestore.PutResult) == {"sha256": str, "size": int}
    assert get_type_hints(digestore.DigestMismatchError.__init__) == {
        "expected": str,
        "actual": str,
        "return": type(None),
    }
    for name in (
        "__init__",
        "put",
        "open",
        "exists",
        "verify",
        "delete",
        "materialize",
        "prune",
        "keys",
    ):
        method = getattr(digestore.Store, name)
        hints = get_type_hints(method)
        assert "return" in hints
        for parameter in inspect.signature(method).parameters:
            if parameter != "self":
                assert parameter in hints, name
