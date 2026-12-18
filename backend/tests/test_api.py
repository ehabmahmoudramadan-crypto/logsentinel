from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

CORPUS = Path(__file__).resolve().parents[2] / "public" / "corpus"
client = TestClient(app)


def ingest_corpus():
    response = None
    for source, name in (("idp", "auth.jsonl"), ("sshd", "sshd.log"), ("nginx", "nginx-access.log")):
        lines = (CORPUS / name).read_text().splitlines()
        response = client.post("/ingest", json={"source": source, "lines": lines})
        assert response.status_code == 200
    return response.json()


def test_ingest_then_alerts_cases_and_events():
    summary = ingest_corpus()
    assert summary["events_total"] == 4205
    assert summary["alerts_total"] == 22
    assert summary["rejected"]

    alerts = client.get("/alerts").json()
    assert len(alerts["alerts"]) == 22

    cases = client.get("/cases").json()["cases"]
    assert len(cases) == 8
    assert cases[0]["severity"] == "critical"

    spray = client.get("/events", params={"ip": "203.0.113.61", "limit": 5}).json()["events"]
    assert spray and all(event["ip"] == "203.0.113.61" for event in spray)


def test_unknown_alert_is_a_404():
    assert client.get("/alerts/LS-99-001").status_code == 404


def test_reputation_is_labelled_as_a_snapshot():
    body = client.get("/reputation/203.0.113.44").json()
    assert body["entry"]["listed"] is True
    assert body["entry"]["synthetic"] is True


def test_model_endpoint_serves_the_exported_coefficients():
    body = client.get("/model").json()
    assert len(body["coef"]) == len(body["feature_names"])
