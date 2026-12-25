from app.verify import compare_findings

def finding(rule, path, message):
    return {"check_id": rule, "path": path, "extra": {"message": message}}

def test_reports_fixed_when_original_finding_disappears():
    result = compare_findings([finding("r1", "a.py", "unsafe")], [])
    assert result["verdict"] == "fixed"
    assert len(result["fixed"]) == 1

def test_reports_unresolved_when_finding_remains():
    item = finding("r1", "a.py", "unsafe")
    result = compare_findings([item], [item])
    assert result["verdict"] == "unresolved"

def test_reports_regression_for_new_finding():
    result = compare_findings([], [finding("r2", "b.py", "new issue")])
    assert result["verdict"] == "regression"
