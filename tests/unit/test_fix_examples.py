from src.analyzers.tools.fix_examples import get_fix_example


def test_known_cwe_python_returns_example():
    result = get_fix_example("CWE-89", "Python")
    assert result["fix_example"]
    assert "parameterized" in result["fix_example"].lower() or "%" in result["fix_example"]


def test_known_cwe_java_returns_example():
    result = get_fix_example("CWE-89", "Java")
    assert "PreparedStatement" in result["fix_example"]


def test_known_cwe_javascript_returns_example():
    result = get_fix_example("CWE-79", "JavaScript")
    assert result["fix_example"]


def test_unknown_cwe_returns_generic():
    result = get_fix_example("CWE-9999", "Ruby")
    assert result["fix_example"]
    assert "cwe" in result["fix_example"].lower() or "mitre" in result["fix_example"].lower()


def test_known_cwe_unknown_language_falls_back():
    result = get_fix_example("CWE-798", "Cobol")
    assert result["fix_example"]


def test_result_contains_expected_fields():
    result = get_fix_example("CWE-22", "Python")
    assert "cwe_id" in result
    assert "language" in result
    assert "fix_example" in result


def test_case_insensitive_lookup():
    result1 = get_fix_example("cwe-89", "python")
    result2 = get_fix_example("CWE-89", "Python")
    assert result1["fix_example"] == result2["fix_example"]
