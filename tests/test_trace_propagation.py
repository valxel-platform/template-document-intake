"""T-173: the trace survives this component. A request that arrives with a W3C `traceparent` is a
span in the caller's trace, and the calls it makes to other services carry that same trace on. A
document's checks run later in the pipeline, in the trace it was declared in, and its event goes to
Kafka with that trace. These fail if telemetry.setup stops instrumenting FastAPI or httpx, the
document forgets its trace, or an event loses its traceparent header."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from intake import telemetry

Downstream = tuple[str, list[dict[str, str]]]
TRACE, PARENT = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
CALLER = f"00-{TRACE}-{PARENT}-01"
SPANS = InMemorySpanExporter()
telemetry.setup("trace-test", exporter=SPANS)


@pytest.fixture
def downstream() -> Iterator[Downstream]:
    """Another service, on localhost: what each call to it carried."""
    seen: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/api", seen
    server.shutdown()


def _app(url: str) -> FastAPI:
    app = FastAPI()

    @app.get("/work")
    def work() -> dict[str, str]:
        httpx.get(url, timeout=5)
        return {"ok": "yes"}

    telemetry.setup("trace-test", app=app)
    return app


def test_a_request_joins_the_callers_trace_and_carries_it_to_what_it_calls(downstream: Downstream) -> None:
    url, seen = downstream
    SPANS.clear()
    with TestClient(_app(url)) as client:
        r = client.get("/work", headers={"traceparent": CALLER})
    assert r.status_code == 200
    server = [s for s in SPANS.get_finished_spans() if s.kind.name == "SERVER"]
    assert server and all(f"{s.context.trace_id:032x}" == TRACE for s in server)
    assert server[0].parent is not None and f"{server[0].parent.span_id:016x}" == PARENT
    [call] = seen
    _, trace_id, span_id, flags = call["traceparent"].split("-")
    assert trace_id == TRACE and span_id != PARENT and flags == "01"


def test_without_a_traceparent_the_request_starts_a_trace_of_its_own(downstream: Downstream) -> None:
    url, seen = downstream
    with TestClient(_app(url)) as client:
        client.get("/work")
    [call] = seen
    assert call["traceparent"].split("-")[1] not in (TRACE, "0" * 32)


def test_a_document_is_checked_and_published_in_the_trace_it_was_declared_in(env: Any) -> None:
    from intake.relay import Relay

    from .conftest import PDF, auth
    from .fakes import Producer

    body = {"type": "lab-report", "filename": "report.pdf", "format": "pdf", "size": 1000}
    r = env.client.post("/documents", json=body, headers={**auth("uploader"), "traceparent": CALLER})
    assert r.status_code == 201, r.text
    doc_id = r.json()["id"]
    env.storage.put_quarantine(r.json()["upload"]["fields"]["key"], PDF)
    assert env.client.post(f"/documents/{doc_id}/uploaded", headers=auth("uploader")).status_code == 202
    SPANS.clear()
    env.process()  # later, in the pipeline: no request, no current trace
    [span] = [s for s in SPANS.get_finished_spans() if s.name == "intake.process"]
    assert f"{span.context.trace_id:032x}" == TRACE
    producer = Producer()
    Relay(env.store, env.rt.pipeline.contracts, producer).step()
    [sent] = producer.sent
    assert sent["headers"]["traceparent"].decode().split("-")[1] == TRACE


def test_a_document_declared_without_a_trace_gets_one_of_its_own(env: Any) -> None:
    doc_id = env.upload()
    SPANS.clear()
    env.process()
    [span] = [s for s in SPANS.get_finished_spans() if s.name == "intake.process"]
    assert f"{span.context.trace_id:032x}" != TRACE and env.store.docs[doc_id].status == "extracted"
