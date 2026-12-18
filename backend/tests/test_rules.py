import json
from pathlib import Path

from app.parser import parse_corpus
from app.rules import run_rules

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "public" / "corpus"
REFERENCE = ROOT / "research" / "engine-alerts.json"


def alerts():
    events, _ = parse_corpus(
        [
            ("idp", (CORPUS / "auth.jsonl").read_text()),
            ("sshd", (CORPUS / "sshd.log").read_text()),
            ("nginx", (CORPUS / "nginx-access.log").read_text()),
        ]
    )
    return run_rules(events)


def test_the_python_port_matches_the_browser_engine_alert_for_alert():
    found, counts = alerts()
    reference = json.loads(REFERENCE.read_text())
    assert [alert.id for alert in found] == [alert["id"] for alert in reference["alerts"]]
    assert counts == reference["counts"]


def test_one_quiet_rule_is_expected_to_stay_quiet():
    _, counts = alerts()
    assert counts["LS-01"] == 0
    assert counts["LS-05"] == 6
