import sys
import types

import pytest

from llm_guard.transformers_helpers import is_onnx_supported


@pytest.fixture(autouse=True)
def clear_cache():
    is_onnx_supported.cache_clear()
    yield
    is_onnx_supported.cache_clear()


def _fake_optimum(monkeypatch, onnxruntime):
    monkeypatch.setitem(sys.modules, "optimum", types.ModuleType("optimum"))
    monkeypatch.setitem(sys.modules, "optimum.onnxruntime", onnxruntime)


def test_onnx_is_not_supported_when_optimum_is_missing(monkeypatch):
    # A None entry makes the import raise ModuleNotFoundError.
    monkeypatch.setitem(sys.modules, "optimum", None)
    monkeypatch.delitem(sys.modules, "optimum.onnxruntime", raising=False)

    assert is_onnx_supported() is False


@pytest.mark.parametrize("error", [ImportError, RuntimeError])
def test_onnx_is_not_supported_when_optimum_is_incompatible(monkeypatch, error):
    class BrokenModule(types.ModuleType):
        def __getattr__(self, name):
            raise error("incompatible with the installed transformers")

    _fake_optimum(monkeypatch, BrokenModule("optimum.onnxruntime"))

    assert is_onnx_supported() is False


def test_onnx_is_supported_when_models_load(monkeypatch):
    module = types.ModuleType("optimum.onnxruntime")
    monkeypatch.setattr(module, "ORTModelForSequenceClassification", object, raising=False)
    _fake_optimum(monkeypatch, module)

    assert is_onnx_supported() is True
