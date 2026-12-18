from app.parser import parse_nginx
from app.store import event_document, search_body


def test_search_body_filters_only_what_was_asked_for():
    assert search_body() == {
        "size": 100,
        "sort": [{"@timestamp": "asc"}, {"id": "asc"}],
        "query": {"match_all": {}},
    }
    body = search_body(source="nginx", ip="203.0.113.10", user=None, limit=10)
    assert body["query"]["bool"]["filter"] == [{"term": {"source": "nginx"}}, {"term": {"ip": "203.0.113.10"}}]
    assert body["size"] == 10


def test_document_carries_the_elasticsearch_timestamp_field():
    event = parse_nginx(
        '192.0.2.5 - - [17/Dec/2026:00:03:00 +0000] "GET /health HTTP/1.1" 200 62 "-" "kube-probe/1.29" rt=0.004',
        "web-0001",
        1,
    )
    document = event_document(event)
    assert document["@timestamp"] == document["ts"]
    assert document["status"] == 200
