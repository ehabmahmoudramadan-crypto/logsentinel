from pathlib import Path

from app.parser import parse_corpus, parse_nginx, parse_sshd

CORPUS = Path(__file__).resolve().parents[2] / "public" / "corpus"


def load():
    return parse_corpus(
        [
            ("idp", (CORPUS / "auth.jsonl").read_text()),
            ("sshd", (CORPUS / "sshd.log").read_text()),
            ("nginx", (CORPUS / "nginx-access.log").read_text()),
        ]
    )


def test_the_whole_corpus_parses_to_the_same_event_count_as_the_browser():
    events, issues = load()
    assert len(events) == 4205
    assert len(issues) == 2


def test_ids_line_up_with_the_ground_truth():
    events, _ = load()
    ids = {event.id for event in events}
    assert {"idp-0001", "sshd-0001", "web-0001"} <= ids


def test_an_sshd_failure_keeps_host_and_address():
    event = parse_sshd(
        "Dec 17 03:12:04 auth-01 sshd[24000]: Failed password for invalid user root from 203.0.113.44 port 51000 ssh2",
        "sshd-0001",
        1,
    )
    assert (event.host, event.user, event.ip, event.result) == ("auth-01", "root", "203.0.113.44", "failure")


def test_a_truncated_request_line_is_rejected_not_guessed():
    try:
        parse_nginx(
            '203.0.113.61 - - [17/Dec/2026:08:44:12 +0000] "GET /api/v1/rates HTTP/1.1" 200',
            "web-0001",
            1,
        )
    except ValueError as error:
        assert "combined-format" in str(error)
    else:  # pragma: no cover
        raise AssertionError("a line without a status and a size should not parse")
