from app.independent import compare_independent

def result(engine, findings):
    return {"status":"completed","engines":[{"engine":engine,"status":"completed","findings":findings}]}

def test_independent_engine_passes_without_new_findings():
    item={"id":"B101","path":"a.py","message":"issue"}
    out=compare_independent(result("Bandit",[item]),result("Bandit",[item]))
    assert out["verdict"]=="pass"
    assert out["independent_engine"] is True

def test_independent_engine_detects_regression():
    out=compare_independent(result("Bandit",[]),result("Bandit",[{"id":"B102","path":"b.py","message":"new"}]))
    assert out["verdict"]=="regression"

def test_missing_engine_is_inconclusive():
    out=compare_independent({"status":"inconclusive","engines":[]},{"status":"completed","engines":[]})
    assert out["verdict"]=="inconclusive"
