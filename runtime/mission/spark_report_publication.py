"""One owner-reviewed Spark document read and a signed attachment for an enrolled coding PR."""
import base64
from copy import deepcopy
from decimal import Decimal
import re
import secrets
from threading import RLock
import time
from urllib.parse import urlsplit

from providers.exact import ExactCallError
from runtime.browser_agent.public_navigation import (
    CHROMIUM_OPERATION, CHROMIUM_TRANSPORT, NavigationRequest, OPERATION, TRANSPORT, _render_binding,
)
from runtime.memory_patch.contracts.serialization import canonical_sha256
from runtime.mission.git_publish import REPORT_PATH, SparkReportBlob
from runtime.mission.git_recipe import sha256
from runtime.mobile_gateway.wire import verify


SOURCES = ("https://www.iana.org/help/example-domains", "https://www.rfc-editor.org/rfc/rfc2606.txt",
           "https://www.rfc-editor.org/rfc/rfc3092.txt")
RECORD_NAME = "spark-publication.json"


def require(condition, code):
    if not condition:
        raise ExactCallError(code)


def live_source_receipt(page, request, document_transport, source_sha):
    require(type(page) is dict, "REPORT_SOURCE_RECEIPT_CHANGED")
    receipt = page.get("receipt")
    chromium = document_transport == CHROMIUM_TRANSPORT
    require(document_transport in (TRANSPORT, CHROMIUM_TRANSPORT) and type(receipt) is dict
            and page.get("requested_url") == request.url and receipt.get("transport_mode") is None
            and receipt.get("operation") == (CHROMIUM_OPERATION if chromium else OPERATION)
            and receipt.get("transport") == document_transport and receipt.get("request_sha256") == request.digest
            and receipt.get("request_id") == request.request_id and receipt.get("origin") == request.origin
            and receipt.get("state") == "OBSERVED" and receipt.get("transport_closed") is True
            and receipt.get("source_sha") == source_sha and receipt.get("automatic_retry") is False
            and receipt.get("receipt_sha256") == canonical_sha256(
                {k: v for k, v in receipt.items() if k != "receipt_sha256"}),
            "REPORT_SOURCE_RECEIPT_CHANGED")
    if chromium:
        body_sha = receipt.get("document_sha256")
        capsule = receipt.get("capsule_digest")
        require(receipt.get("render_mode") == "NETWORKLESS_CHROMIUM" and receipt.get("chromium_launched") is True
                and receipt.get("worker_closed") is True and receipt.get("profile_cleanup") == "VERIFIED"
                and page.get("content_type") in ("text/html", "text/plain")
                and type(page.get("url")) is str and type(capsule) is str and re.fullmatch("[a-f0-9]{64}", capsule)
                and type(body_sha) is str and re.fullmatch("[a-f0-9]{64}", body_sha)
                and body_sha == page.get("document_sha256")
                and receipt.get("binding_sha256") == _render_binding(
                    request, page["url"], page["content_type"], body_sha, (source_sha, capsule), receipt["render_mode"]),
                "REPORT_CHROMIUM_RECEIPT_REQUIRED")
    else:
        require("render_mode" not in receipt, "REPORT_SOURCE_RECEIPT_CHANGED")
    return receipt


class SparkReportPublication:
    def __init__(self, handoff):
        self.handoff = handoff
        self.lock = RLock()
        self.review = self.result = None
        self.attempted = False

    def _models(self):
        provider = self.handoff.chat.live
        models, reason = provider.catalog()
        require(not reason, "REPORT_MODEL_CATALOG_REQUIRED")
        return sorted(row["id"] for row in models if row["price_class"] == "FREE"
                      and row.get("pricing_override_count") == 0 and provider.supports_agent(row))

    def prepare(self, session, turn_id, document_transport=TRANSPORT):
        statement, _ = self.handoff.resolve(turn_id)
        require(statement["session_sha256"] == session, "REPORT_SESSION_CHANGED")
        with self.lock:
            require(not self.attempted and not (self.handoff.chat.state / RECORD_NAME).exists(),
                    "REPORT_ALREADY_ATTEMPTED")
            self.handoff.chat.connect.document_readers(document_transport)
            if self.review is None:
                models = self._models()
                require(models, "REPORT_FREE_TOOL_MODEL_UNAVAILABLE")
                model = next((name for name in models if name.endswith(":free")), models[0])
                host = self.handoff.host
                review = {"schema": "aioa.spark-report-review.v1", "request_id": secrets.token_hex(16),
                          "coding_turn": turn_id, "coding_receipt_sha256": canonical_sha256(statement),
                          "session_sha256": session, "source_url": secrets.choice(SOURCES),
                          "document_transport": document_transport,
                          "model": model, "max_cost_usd": "0", "max_generations": 2, "path": REPORT_PATH,
                          "core_instance_id": host.instance_id, "host_source": list(host.source),
                          "expires_at": min(int(time.time()) + 300, host.managed_python.expires_at)}
                self.review = {**review, "review_digest": canonical_sha256(review)}
            require(self.review["coding_turn"] == turn_id and self.review["session_sha256"] == session
                    and self.review["document_transport"] == document_transport
                    and time.time() < self.review["expires_at"], "REPORT_REVIEW_EXPIRED_OR_CHANGED")
            return deepcopy(self.review)

    def run(self, session, turn_id, digest, execute):
        with self.lock:
            require(self.review is not None, "REPORT_REVIEW_REQUIRED")
            review = self.prepare(session, turn_id, self.review["document_transport"])
            require(digest == review["review_digest"], "REPORT_REVIEW_DIGEST_CHANGED")
            self.attempted = True
        host = self.handoff.host

        def guard():
            host._require_qualified_operator()
            host.foundation.lifecycle.require_execution()
            self.handoff.chat.coding_effects.check_enrollment()
            require(time.time() < review["expires_at"] and review["model"] in self._models(),
                    "REPORT_REVIEW_EXPIRED_OR_CHANGED")

        guard()
        url = review["source_url"]
        prompt = f"Read {url} and create a downloadable PDF with three short facts from this single source."
        result = execute({"id": review["request_id"], "mode": "AUTO", "model": review["model"],
                          "prompt": prompt, "document_transport": review["document_transport"]}, guard)
        guard()
        pages, generations = result.get("page_reads", []), result.get("generations", [])
        require(result.get("state") != "OFFLINE_FIXTURE", "REPORT_OFFLINE_SOURCE_DENIED")
        require(result.get("state") == "LIVE" and result.get("skill") == "pdf_report"
                and result.get("model") == review["model"] and result.get("finish_reason") == "stop"
                and len(pages) == 1 and len(generations) == 2 and Decimal(result["cost_usd"]) == 0
                and all(g["usage"] is not None and g["cost_usd"] is not None and Decimal(g["cost_usd"]) == 0
                        and re.fullmatch("[a-f0-9]{64}", g["generation_sha256"]) for g in generations)
                and generations[0]["generation_sha256"] != generations[1]["generation_sha256"],
                "REPORT_PROVIDER_RECEIPT_REQUIRED")
        page = pages[0]
        request = NavigationRequest(session, review["request_id"], "https://" + urlsplit(url).netloc, url)
        receipt = live_source_receipt(page, request, review["document_transport"], host.source[0])
        artifact, binding = result["artifact_draft"], result["artifact_receipt"]
        raw = base64.b64decode(artifact["data"], validate=True)
        require(artifact["name"] == "agent-report.pdf" and artifact["media_type"] == "application/pdf"
                and artifact["sha256"] == binding["sha256"] == sha256(raw)
                and artifact["bytes"] == binding["bytes"] == len(raw)
                and binding["source_receipt_sha256"] == receipt["receipt_sha256"]
                and binding["summary_generation_sha256"] == generations[-1]["generation_sha256"]
                and binding["receipt_sha256"] == canonical_sha256({k: v for k, v in binding.items() if k != "receipt_sha256"}),
                "REPORT_ARTIFACT_CHANGED")
        proof = {"review": review, "page_url": page["url"], "document_sha256": page["document_sha256"],
                 "browser_receipt_sha256": receipt["receipt_sha256"], "generations": generations,
                 "artifact": binding, "authority": "NONE"}
        blob = SparkReportBlob(raw, canonical_sha256(proof))
        signed = {"statement": proof, "signature": host.identity.sign(proof)}
        from runtime.mission.modular_chat import write_atomic

        with self.lock:
            write_atomic(self.handoff.chat.state / RECORD_NAME, {"receipt": signed, "data": artifact["data"]})
            self.result = (blob, signed)
        return {"report": blob.metadata(), "receipt": deepcopy(signed), "data": artifact["data"]}

    def resolve(self, statement, digest=None):
        with self.lock:
            require(self.result is not None, "REPORT_SIGNED_RESULT_REQUIRED")
            blob, signed = self.result
            proof = signed["statement"]
            verify(self.handoff.host.identity.spki, signed["signature"], proof)
            require(proof["review"]["coding_receipt_sha256"] == canonical_sha256(statement)
                    and proof["review"]["session_sha256"] == statement["session_sha256"]
                    and blob.receipt_sha256 == canonical_sha256(proof)
                    and (digest is None or digest == blob.receipt_sha256), "REPORT_SIGNED_RESULT_CHANGED")
            return blob, deepcopy(signed)
