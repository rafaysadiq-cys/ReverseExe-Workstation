import pytest
from reversex.architecture import Ok, Err, Some, NONE
from reversex.formats.pe.parser import PEParser
from reversex.formats.elf.parser import ELFParser
from reversex.architecture.traits import BinaryParserTrait


def test_rust_monadic_result():
    ok_res = Ok(42)
    assert ok_res.is_ok() is True
    assert ok_res.is_err() is False
    assert ok_res.unwrap() == 42
    assert ok_res.unwrap_or(0) == 42

    err_res = Err("Fatal error")
    assert err_res.is_ok() is False
    assert err_res.is_err() is True
    assert err_res.unwrap_or(100) == 100

    with pytest.raises(ValueError):
        err_res.unwrap()


def test_rust_monadic_option():
    some_val = Some("found")
    assert some_val.is_some() is True
    assert some_val.is_none() is False
    assert some_val.unwrap() == "found"

    none_val = NONE
    assert none_val.is_some() is False
    assert none_val.is_none() is True
    assert none_val.unwrap_or("fallback") == "fallback"


def test_trait_conformance():
    # Verify that PEParser and ELFParser satisfy BinaryParserTrait methods
    for parser_cls in (PEParser, ELFParser):
        assert hasattr(parser_cls, "get_summary")
        assert hasattr(parser_cls, "get_sections")
        assert hasattr(parser_cls, "get_imports")
        assert hasattr(parser_cls, "get_exports")
        assert hasattr(parser_cls, "get_executable_section_data")
        assert hasattr(parser_cls, "get_raw_entrypoint_bytes")
