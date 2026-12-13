"""Primary ViPhish HTTP API backed by the normalized research database."""

from __future__ import annotations

import json
import mimetypes
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from backend.core.database.research_core import CollectionCoordinator, DuplicateOriginalURL
from backend.modules.collection.urlscan.api_key import resolve_api_key, write_api_key
from backend.paths import DATA_ROOT
from backend.repositories.research_core import LabelConflict, ResearchCoreRepository
from backend.viphish_app.services.research_core_views import ResearchCoreViews
from backend.viphish_app.services.tasks import TaskService


_ID = re.compile(r"^[1-9][0-9]*$")
_STATIC = Path(__file__).resolve().parents[2] / "frontend" / "public" / "app"


def handler(repository: ResearchCoreRepository, exporter=None,
            coordinator: CollectionCoordinator | None = None,
            task_service: TaskService | None = None,
            data_root: Path | None = None):
    views = ResearchCoreViews(repository)
    shutdown_lock = threading.Lock()
    settings_data_root = Path(data_root) if data_root is not None else DATA_ROOT

    def urlscan_status() -> dict:
        key, source = resolve_api_key(settings_data_root)
        return {"configured": key is not None, "source": source if key is not None else None}

    def database_status() -> dict:
        try:
            repository.database.ping()
            return {"ready": True, "path": str(repository.database.path)}
        except (sqlite3.Error, OSError) as exc:
            return {"ready": False, "path": str(repository.database.path), "error": str(exc)}

    def system_status() -> dict:
        return {"database": database_status(), "urlscan": urlscan_status()}

    def sample_in_run(sample_id: int, run_id=None) -> dict:
        sample = repository.sample(sample_id)
        if run_id not in (None, "") and (not str(run_id).isdigit() or
                                           int(run_id) != sample["collection_id"]):
            raise ValueError("Sample ID does not belong to this Collection")
        return sample

    def expected_label_version(value):
        if value in (None, 0, "0", ""):
            return None
        if not isinstance(value, str) or len(value) > 64:
            raise ValueError("Invalid expected label version")
        return value

    def write_urlscan_key(data: dict) -> dict:
        if set(data) == {"clear"} and data["clear"] is True:
            write_api_key(settings_data_root, None)
            return urlscan_status()
        if set(data) != {"api_key"} or not isinstance(data["api_key"], str):
            raise ValueError("Provide api_key or clear=true")
        key = data["api_key"].strip()
        if not key or len(key) > 512 or any(ch.isspace() for ch in key):
            raise ValueError("Invalid URLScan API key")
        write_api_key(settings_data_root, key)
        return urlscan_status()

    def legacy_discovery_task(data: dict) -> dict:
        if task_service is None:
            raise RuntimeError("Task runtime is not configured")
        source = data.get("source")
        if source not in ("urlscan", "blacklist", "vn_collection"):
            raise ValueError("Unsupported collection source")
        now = datetime.now(timezone.utc)
        discovery = {"source": source}
        collection_type = {"urlscan": "URLScan", "blacklist": "Blacklist",
                           "vn_collection": "VN Collection"}[source]
        if source == "blacklist":
            allowed = {"source", "capture_workers", "providers", "collection_mode", "recent_days",
                       "max_unique_urls", "window_start", "window_end"}
            if set(data) - allowed:
                raise ValueError("Invalid Blacklist task options")
            discovery.update({
                "providers": data.get("providers", ["openphish"]),
                "mode": data.get("collection_mode", "incremental"),
                "max_candidates": min(TaskService.MAX_CANDIDATES,
                                      int(data.get("max_unique_urls", TaskService.MAX_CANDIDATES))),
            })
            if "recent_days" in data:
                discovery["recent_days"] = int(data["recent_days"])
            if "window_start" in data:
                discovery["window_start"] = data["window_start"]
            if "window_end" in data:
                discovery["window_end"] = data["window_end"]
        else:
            allowed = {"source", "capture_workers", "request_budget", "max_urls", "max_unique_urls",
                       "window_mode", "preset_hours", "start", "end",
                       "strategies", "target_terms"}
            if set(data) - allowed:
                raise ValueError("Invalid discovery task options")
            hours_value = data.get("preset_hours", 24)
            if source == "vn_collection":
                hours = int(hours_value)
                if data.get("window_mode") == "custom":
                    discovery["start"], discovery["end"] = data.get("start"), data.get("end")
                else:
                    discovery["start"] = (now - timedelta(hours=hours)).isoformat(timespec="seconds").replace("+00:00", "Z")
                    discovery["end"] = now.isoformat(timespec="seconds").replace("+00:00", "Z")
                discovery["strategies"] = data.get("strategies", ["domain", "language"])
                discovery["target_terms"] = data.get("target_terms", [])
                maximum = data.get("max_unique_urls", 100)
            else:
                if data.get("window_mode") == "custom":
                    discovery["start"], discovery["end"] = data.get("start"), data.get("end")
                else:
                    hours = int(hours_value)
                    discovery["start"] = (now - timedelta(hours=hours)).isoformat(timespec="seconds").replace("+00:00", "Z")
                    discovery["end"] = now.isoformat(timespec="seconds").replace("+00:00", "Z")
                maximum = data.get("max_urls")
            discovery["request_budget"] = int(data.get("request_budget", 10))
            discovery["max_candidates"] = min(TaskService.MAX_CANDIDATES,
                                              int(maximum) if maximum not in (None, "")
                                              else TaskService.MAX_CANDIDATES)
        name = f"{collection_type} · {now.strftime('%Y-%m-%d %H:%M UTC')}"
        return task_service.start_discovery(
            collection_type, name, discovery,
            capture_workers=data.get("capture_workers", TaskService.DEFAULT_CAPTURE_WORKERS),
        )

    class CoreHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        @staticmethod
        def _read_artifact(sample_id, kind, limit):
            path = repository.database.artifact(sample_id, kind)
            if path.stat().st_size > limit:
                raise ValueError(f"{kind} artifact exceeds the review limit")
            return path.read_bytes()

        def _review_evidence(self, sample_id):
            sample = repository.sample(sample_id)

            def artifact(kind, limit):
                try:
                    return self._read_artifact(sample_id, kind, limit)
                except (ValueError, OSError):
                    return None

            dom_bytes = artifact("dom", 4 * 1024 * 1024)
            html_bytes = artifact("html", 4 * 1024 * 1024)
            text_bytes = artifact("text", 1024 * 1024)
            metadata_bytes = artifact("metadata", 128 * 1024)
            dom = json.loads(dom_bytes.decode("utf-8", errors="strict")) if dom_bytes else None
            metadata = json.loads(metadata_bytes.decode("utf-8", errors="strict")) if metadata_bytes else {}
            if not isinstance(metadata, dict):
                metadata = {}
            visible = dom.get("visible_text") if isinstance(dom, dict) else None
            text = text_bytes.decode("utf-8", errors="strict") if text_bytes else None
            normalize = lambda value: " ".join(value.split()).casefold() if isinstance(value, str) else None
            evidence_quality = metadata.get("evidence_quality")
            if not isinstance(evidence_quality, dict):
                evidence_quality = {}
            evidence = {
                "html_available": html_bytes is not None,
                "text_available": text is not None,
                "text_matches_dom": text is not None and isinstance(visible, str)
                    and normalize(text) == normalize(visible),
                "capture_status": metadata.get("capture_status"),
                "navigation_status": metadata.get("navigation_status"),
                "navigation_success": metadata.get("navigation_success"),
                "evidence_quality": evidence_quality,
            }
            return sample, dom, html_bytes.decode("utf-8", errors="replace") if html_bytes else "", evidence, metadata

        def send(self, status, data, mime="application/json"):
            body = data if isinstance(data, bytes) else json.dumps(
                data, ensure_ascii=False, separators=(",", ":")
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; object-src 'none'; frame-src 'none'; "
                "base-uri 'none'; form-action 'self'",
            )
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

        def send_file(self, path, filename):
            size = path.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True

        def send_artifact(self, path, mime):
            size = path.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; connect-src 'self'; object-src 'none'; frame-src 'none'; "
                "base-uri 'none'; form-action 'self'",
            )
            self.end_headers()
            try:
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True

        def valid_host(self):
            if self.headers.get("Host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
                raise ValueError("Invalid Host")

        @staticmethod
        def _page(query):
            limit = int(query.get("limit", ["100"])[-1])
            offset = int(query.get("offset", ["0"])[-1])
            if not 1 <= limit <= 1000 or offset < 0:
                raise ValueError("Invalid page")
            return limit, offset

        def do_GET(self):
            try:
                self.valid_host()
                parsed = urlparse(self.path)
                query = parse_qs(parsed.query)
                q = {key: values[-1] for key, values in query.items()}
                path = parsed.path.rstrip("/") or "/"
                static = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css",
                          "/favicon.svg": "favicon.svg"}
                if path in static:
                    file = _STATIC / static[path]
                    mime = {".html": "text/html; charset=utf-8",
                            ".js": "text/javascript; charset=utf-8",
                            ".css": "text/css; charset=utf-8",
                            ".svg": "image/svg+xml"}[file.suffix]
                    return self.send(200, file.read_bytes(), mime)
                if path == "/api/dashboard/summary":
                    system = system_status()
                    try:
                        summary = views.dashboard_summary()
                    except sqlite3.Error:
                        return self.send(200, {
                            "system": system,
                            "statistics_available": False,
                        })
                    summary["system"] = system
                    summary["statistics_available"] = True
                    return self.send(200, summary)
                if path == "/api/data-center/runs":
                    return self.send(200, views.data_center_runs(q))
                if path == "/api/data-center/samples":
                    return self.send(200, views.data_center_samples(q))
                if path == "/api/labeled-data/summary":
                    return self.send(200, views.labeled_summary())
                if path == "/api/labeled-data/samples":
                    return self.send(200, views.labeled_samples(q, read_only=q.get("read_only") == "1"))
                if path == "/api/labeled-data/sample":
                    run_id, sample_id = q.get("run_id", ""), q.get("sample_id", "")
                    if not run_id or not sample_id:
                        raise ValueError("Collection ID and Sample ID are required")
                    return self.send(200, views.labeled_sample(run_id, sample_id, q.get("capture_id")))
                if path == "/api/labeled-data/ml-ready":
                    limit, offset = self._page(query)
                    return self.send(200, repository.ml_include_page(limit=limit, offset=offset))
                if path == "/api/ml-training/summary":
                    return self.send(200, views.ml_training_summary())
                if path == "/api/ml-training/samples":
                    return self.send(200, views.ml_training_samples(q))
                if path == "/api/data-center/run/" or path.startswith("/api/data-center/run/"):
                    collection_id = path.rsplit("/", 1)[-1]
                    result = views.data_center_run(collection_id)
                    if task_service:
                        result["related_tasks"] = [item for item in task_service.list(limit=100)["items"]
                                                   if item.get("collection_id") == int(collection_id)]
                    return self.send(200, result)
                if path.startswith("/api/data-center/sample/"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 5:
                        raise ValueError("Invalid Sample path")
                    return self.send(200, views.data_center_sample(parts[3], parts[4], q))
                if path == "/api/review/completion":
                    run_id = q.get("run_id", "")
                    if not run_id:
                        raise ValueError("Collection ID is required")
                    return self.send(200, views.review_completion(run_id))
                if path in ("/api/review/cqf/progress", "/api/review/vrf/progress"):
                    collection_id=q.get("collection_id", "")
                    if not collection_id.isdigit() or int(collection_id)<1:
                        raise ValueError("Collection ID is required")
                    return self.send(200, views.review_filter_progress(
                        path.split("/")[3].upper(),collection_id))
                if path.startswith("/api/artifact/"):
                    parts = path.strip("/").split("/")
                    if len(parts) != 4 or not _ID.fullmatch(parts[2]):
                        raise ValueError("Invalid Sample artifact request")
                    file = repository.database.artifact(int(parts[2]), parts[3])
                    mime = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
                    if mime.startswith("text/") or mime in ("application/json", "application/xml"):
                        mime += "; charset=utf-8"
                    return self.send_artifact(file, mime)
                if path == "/api/tasks":
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    limit, offset = self._page(query)
                    return self.send(200, task_service.list(limit=min(limit, 100), offset=offset))
                parts = path.strip("/").split("/")
                if (len(parts) == 4 and parts[:2] in (["api", "task"], ["api", "tasks"]) and
                        re.fullmatch(r"[a-f0-9]{32}", parts[2]) and parts[3] == "events"):
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    return self.stream_task(task_service, parts[2])
                if (len(parts) == 3 and parts[:2] in (["api", "task"], ["api", "tasks"]) and
                        re.fullmatch(r"[a-f0-9]{32}", parts[2])):
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    return self.send(200, task_service.get(parts[2]))
                if path == "/api/collection-types":
                    return self.send(200, {"items": repository.collection_types()})
                if path == "/api/collection-runtime":
                    active = coordinator.active_collection_id if coordinator else None
                    return self.send(200, {"active_collection_id": active,
                                           "active": active is not None})
                if path == "/api/status":
                    database = database_status()
                    return self.send(200, {"ready": database["ready"],
                                           "urlscan": urlscan_status(),
                                           "database": database,
                                           "database_path": str(repository.database.path),
                                           "schema": "viphish_research_v1",
                                           "artifact_root": str(repository.database.artifact_root)})
                if path == "/api/collections":
                    limit, offset = self._page(query)
                    return self.send(200, repository.collections(limit, offset))
                if path == "/api/stats":
                    return self.send(200, repository.stats())
                if path == "/api/ml-dataset/include":
                    limit, offset = self._page(query)
                    page = repository.ml_include_page(
                        limit=limit, offset=offset,
                        phishing_safe_only=query.get("binary", ["0"])[-1] == "1",
                    )
                    return self.send(200, page)
                if path == "/api/ml-dataset-export/current":
                    if exporter is None:
                        return self.send(503, {"error": "ML exporter is not configured"})
                    return self.send(200, exporter.current())
                if path == "/api/ml-dataset-export/status":
                    if exporter is None:
                        return self.send(503, {"error": "ML exporter is not configured"})
                    return self.send(200, exporter.status(query.get("operation_id", [""])[-1]))
                if len(parts := path.strip("/").split("/")) == 4 and parts[:3] == [
                    "api", "ml-dataset-export", "download"
                ]:
                    if exporter is None:
                        return self.send(503, {"error": "ML exporter is not configured"})
                    archive = exporter.download_path(parts[3])
                    job = exporter.current()
                    filename = job.get("filename") or "ViPhish_ML_Dataset.zip"
                    return self.send_file(archive, filename)
                parts = path.strip("/").split("/")
                if len(parts) == 3 and parts[:2] == ["api", "collections"]:
                    if not _ID.fullmatch(parts[2]):
                        raise ValueError("Invalid Collection ID")
                    return self.send(200, repository.collection(int(parts[2])))
                if len(parts) == 4 and parts[:2] == ["api", "collections"]:
                    if not _ID.fullmatch(parts[2]):
                        raise ValueError("Invalid Collection ID")
                    collection_id = int(parts[2])
                    limit, offset = self._page(query)
                    if parts[3] == "samples":
                        return self.send(200, repository.samples(
                            collection_id, limit=limit, offset=offset,
                            stage=query.get("stage", [None])[-1],
                            label=query.get("label", [None])[-1],
                            search=query.get("q", [None])[-1],
                        ))
                    if parts[3] == "errors":
                        return self.send(200, repository.errors(collection_id,
                                                                limit=limit, offset=offset))
                if len(parts) == 3 and parts[:2] == ["api", "samples"]:
                    if not _ID.fullmatch(parts[2]):
                        raise ValueError("Invalid Sample ID")
                    return self.send(200, repository.sample(int(parts[2])))
                if len(parts) == 4 and parts[:2] == ["api", "samples"] and parts[3] == "artifact":
                    raise ValueError("Artifact endpoint must be /api/samples/{id}/artifacts/{kind}")
                if len(parts) == 5 and parts[:2] == ["api", "samples"] and parts[3] == "artifacts":
                    if not _ID.fullmatch(parts[2]):
                        raise ValueError("Invalid Sample ID")
                    file = repository.database.artifact(int(parts[2]), parts[4])
                    mime = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
                    if mime.startswith("text/") or mime in ("application/json", "application/xml"):
                        mime += "; charset=utf-8"
                    return self.send_artifact(file, mime)
                if path == "/api/review/label":
                    sample_id = query.get("sample_id", [""])[-1]
                    stage = query.get("stage", [""])[-1]
                    if not _ID.fullmatch(sample_id):
                        raise ValueError("Invalid Sample ID")
                    sample_in_run(int(sample_id), query.get("run_id", [None])[-1])
                    result = repository.label(int(sample_id), stage)
                    result["version"] = result["updated_at"] or 0
                    result["source"] = None
                    return self.send(200, result)
                raise LookupError("Endpoint not found")
            except LookupError as exc:
                return self.send(404, {"error": str(exc)})
            except sqlite3.Error as exc:
                return self.send(503, {"error": str(exc)})
            except KeyError as exc:
                return self.send(404, {"error": str(exc).strip("'")})
            except (ValueError, TypeError, OSError) as exc:
                return self.send(400, {"error": str(exc)})

        def stream_task(self, service, task_id):
            task = service.get(task_id)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            revision = -1
            try:
                while True:
                    if task["revision"] != revision:
                        payload = json.dumps(task, ensure_ascii=False, separators=(",", ":"))
                        self.wfile.write(f"id: {task['revision']}\nevent: task\ndata: {payload}\n\n".encode())
                        self.wfile.flush()
                        revision = task["revision"]
                    if task["status"] not in TaskService.ACTIVE_STATUSES:
                        self.close_connection = True
                        break
                    task = service.wait_for_update(task_id, revision, timeout=1.0)
                    if task["revision"] == revision:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                self.close_connection = True

        def do_POST(self):
            try:
                self.valid_host()
                allowed = {
                    f"http://127.0.0.1:{self.server.server_port}",
                    f"http://localhost:{self.server.server_port}",
                }
                if self.headers.get("Origin", "") not in allowed:
                    raise ValueError("Invalid Origin")
                if self.headers.get("Content-Type") != "application/json":
                    raise ValueError("Content-Type must be application/json")
                length = int(self.headers.get("Content-Length", "0"))
                request_path = urlparse(self.path).path.rstrip("/")
                max_length = TaskService.MAX_IPC_BYTES if request_path == "/api/tasks/start" else 65536
                if not 0 < length <= max_length:
                    raise ValueError("Invalid request size")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                path = urlparse(self.path).path.rstrip("/")
                if path in ("/api/cqf/rules/toggle", "/api/vrf/rules/toggle"):
                    if set(data) != {"rule_id", "enabled"} or not isinstance(data["enabled"], bool):
                        raise ValueError("Rule update requires rule_id and boolean enabled")
                    if path.startswith("/api/cqf/"):
                        from backend.repositories.cqf import set_rule_enabled, rules_payload
                    else:
                        from backend.repositories.vrf import set_rule_enabled, rules_payload
                    states = set_rule_enabled(data["rule_id"], data["enabled"])
                    rules = rules_payload()
                    return self.send(200, {"rule_id": data["rule_id"],
                                           "enabled": states[data["rule_id"]],
                                           "rules": rules, "items": rules})
                if path == "/api/settings/urlscan":
                    return self.send(200, {"urlscan": write_urlscan_key(data)})
                if path == "/api/tasks":
                    return self.send(202, legacy_discovery_task(data))
                if path in ("/api/review/cqf/evaluate", "/api/review/vrf/evaluate"):
                    if set(data) - {"sample_id", "apply"} or "sample_id" not in data:
                        raise ValueError("Invalid automatic review request")
                    sample_id = str(data["sample_id"])
                    if not _ID.fullmatch(sample_id):
                        raise ValueError("Invalid Sample ID")
                    apply = data.get("apply", False)
                    if not isinstance(apply, bool):
                        raise ValueError("apply must be boolean")
                    if apply:
                        raise ValueError("Automatic labels must run on the selected Collection")
                    sample_id = int(sample_id)
                    sample, dom, html, evidence, _metadata = self._review_evidence(sample_id)
                    if path.endswith("/cqf/evaluate"):
                        from backend.repositories import cqf
                        screenshot = None
                        try:
                            screenshot = repository.database.artifact(sample_id, "screenshot")
                        except (ValueError, OSError):
                            pass
                        evidence["screenshot_features"] = cqf.screenshot_features(screenshot)
                        result = cqf.classify_dom(dom, evidence, cqf.enabled_rule_ids())
                        result.update({"sample_id": sample_id, "engine_revision": cqf.ENGINE_REVISION})
                        proposed = {"HAS_QUALITY": "QUALITY", "NO_QUALITY": "NO_QUALITY"}.get(result["label"])
                    else:
                        from backend.repositories import vrf
                        vrf_evidence = {key: evidence[key] for key in
                                        ("html_available", "text_matches_dom")}
                        result = vrf.classify(
                            dom, html=html, url=sample["original_url"], evidence=vrf_evidence,
                            enabled_rules=vrf.enabled_rule_ids(),
                        )
                        result.update({"sample_id": sample_id, "engine_revision": vrf.ENGINE_REVISION})
                        proposed = {"VN_RELEVANT": "VN_RELEVANT",
                                    "NOT_VN_RELEVANT": "NOT_VN_RELEVANT",
                                    "UNKNOWN": "UNDETERMINED"}.get(result["label"])
                    result["application"] = {"applied": False, "proposed_label": proposed}
                    return self.send(200, result)

                if path in ("/api/review/cqf/run", "/api/review/vrf/run"):
                    if set(data) != {"collection_id"} or not str(data["collection_id"]).isdigit():
                        raise ValueError("Collection ID is required")
                    name = "CQF" if path.endswith("/cqf/run") else "VRF"
                    return self.send(202, views.start_review_filter(
                        name,str(data["collection_id"])))
                if path == "/api/review/labels":
                    if set(data) - {"run_id", "sample_id", "stage", "label", "request_id",
                                    "expected_version", "comment"} or not {
                            "run_id", "sample_id", "stage", "label", "expected_version"
                    } <= set(data):
                        raise ValueError("Invalid label request")
                    sample_id = str(data["sample_id"])
                    if not _ID.fullmatch(sample_id):
                        raise ValueError("Invalid Sample ID")
                    sample_in_run(int(sample_id), data["run_id"])
                    stage = str(data["stage"])
                    expected = expected_label_version(data["expected_version"])
                    if data["label"] == "UNLABELED":
                        repository.clear_label(int(sample_id), stage,
                                                expected_updated_at=expected)
                        current = repository.label(int(sample_id), stage)
                        return self.send(200, {**current,
                                               "version": current["updated_at"] or 0,
                                               "source": None})
                    current = repository.label(int(sample_id), stage)
                    comment = data.get("comment", current.get("comment"))
                    result = repository.set_label(int(sample_id), stage, data["label"], comment,
                                                  expected_updated_at=expected)
                    return self.send(200, {**result, "version": result["updated_at"],
                                           "source": None})
                if path == "/api/review/note":
                    if set(data) - {"run_id", "sample_id", "stage", "note", "expected_version"} or not {
                            "run_id", "sample_id", "stage", "note"
                    } <= set(data):
                        raise ValueError("Invalid review note request")
                    sample_id = str(data["sample_id"])
                    if not _ID.fullmatch(sample_id) or not isinstance(data["note"], str):
                        raise ValueError("Invalid Sample ID or note")
                    sample_in_run(int(sample_id), data["run_id"])
                    if "expected_version" in data:
                        result = repository.set_note(
                            int(sample_id), data["stage"], data["note"],
                            expected_updated_at=expected_label_version(data["expected_version"]),
                        )
                    else:
                        result = repository.set_note(int(sample_id), data["stage"], data["note"])
                    return self.send(200, {**result, "note": result["comment"],
                                           "version": result["updated_at"] or 0})
                if path == "/api/review/completion":
                    if set(data) != {"run_id", "stage", "completed"} or not isinstance(data["completed"], bool):
                        raise ValueError("Invalid review completion request")
                    if not str(data["run_id"]).isdigit() or int(data["run_id"]) < 1:
                        raise ValueError("Invalid Collection ID")
                    stage = str(data["stage"])
                    if stage not in ("QUALITY", "VIETNAM", "PHISHING"):
                        raise ValueError("Invalid review stage")
                    completion = repository.set_review_completion(
                        int(data["run_id"]), stage, data["completed"]
                    )
                    completion.update(views.review_completion(str(data["run_id"])))
                    completed = completion[{
                        "QUALITY": "quality_completed", "VIETNAM": "vn_completed",
                        "PHISHING": "phishing_completed",
                    }[stage]]
                    return self.send(200, {**completion, "stage": stage,
                                           "completed": completed})
                if path in ("/api/labeled-data/ml-review", "/api/ml-training/remove"):
                    if path.endswith("/remove"):
                        allowed = {"sample_id", "expected_version", "expected_fingerprint"}
                        if set(data) != allowed:
                            raise ValueError("Invalid ML removal request")
                        decision = "PENDING"
                    else:
                        allowed = {"sample_id", "decision", "note", "expected_version",
                                   "expected_fingerprint"}
                        if set(data) != allowed:
                            raise ValueError("Invalid ML review request")
                        decision = data["decision"]
                    sample_id = str(data["sample_id"])
                    if not _ID.fullmatch(sample_id) or decision not in ("INCLUDE", "EXCLUDE", "PENDING"):
                        raise ValueError("Invalid Sample ID or Stage D decision")
                    sample = sample_in_run(int(sample_id))
                    current = repository.label(int(sample_id), "D")
                    expected = expected_label_version(data["expected_version"])
                    detail = views.sample_detail(str(sample["collection_id"]), sample_id)
                    ml_review = detail.get("ml_review")
                    if not ml_review:
                        raise ValueError("Sample is no longer eligible for Stage D review")
                    if data["expected_fingerprint"] not in ("", ml_review["evidence_fingerprint"]):
                        raise LabelConflict({**current, "version": current["updated_at"] or 0})
                    if path.endswith("/remove") and current["label"] != "INCLUDE":
                        raise ValueError("Sample is no longer in Stage D INCLUDE")
                    note = data.get("note", current.get("comment"))
                    if note is not None and (not isinstance(note, str) or len(note) > 10_000):
                        raise ValueError("ML review note must be at most 10000 characters")
                    saved = repository.set_label(int(sample_id), "D", decision, note,
                                                 expected_updated_at=expected)
                    if path.endswith("/remove") and exporter is not None:
                        invalidate = getattr(exporter, "invalidate_preflight", None)
                        if invalidate:
                            invalidate()
                    updated = views.sample_detail(str(sample["collection_id"]), sample_id)
                    return self.send(200, {"ml_review": updated["ml_review"],
                                           "ml_review_summary": views.ml_review_summary()})
                if path == "/api/shutdown":
                    if data:
                        raise ValueError("Shutdown request body must be an empty object")
                    self.send(200, {"stopping": True})
                    timer = threading.Timer(0.1, self.server.shutdown)
                    timer.daemon = True
                    timer.start()
                    return

                rule_match = re.fullmatch(r"/api/review/(cqf|vrf)/rules/([A-Za-z0-9_-]+)", path)
                if rule_match:
                    if set(data) != {"enabled"} or not isinstance(data["enabled"], bool):
                        raise ValueError("Rule update requires one boolean enabled field")
                    if rule_match.group(1) == "cqf":
                        from backend.repositories.cqf import set_rule_enabled
                    else:
                        from backend.repositories.vrf import set_rule_enabled
                    states = set_rule_enabled(rule_match.group(2), data["enabled"])
                    return self.send(200, {"rule_id": rule_match.group(2),
                                           "enabled": states[rule_match.group(2)]})
                if path == "/api/tasks/start":
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    allowed = {"collection_type", "name", "description", "candidates", "capture_workers"}
                    if not {"collection_type", "name", "candidates"} <= set(data) or set(data) - allowed:
                        raise ValueError("Invalid task start body")
                    task = task_service.start(
                        data["collection_type"], data["name"], data["candidates"],
                        description=data.get("description"),
                        capture_workers=data.get("capture_workers", TaskService.DEFAULT_CAPTURE_WORKERS),
                    )
                    return self.send(202, task)
                task_parts = path.strip("/").split("/")
                if (len(task_parts) == 4 and task_parts[:2] == ["api", "task"] and
                        re.fullmatch(r"[a-f0-9]{32}", task_parts[2]) and
                        task_parts[3] in ("pause", "resume", "stop", "cancel", "end")):
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    action = task_parts[3]
                    if action == "resume" and not data:
                        result = task_service.resume(task_parts[2])
                    elif action == "end" and not data:
                        result = task_service.end(task_parts[2])
                    elif action in ("pause", "stop", "cancel") and not data:
                        result = getattr(task_service, action)(task_parts[2])
                    else:
                        raise ValueError("Invalid task control request")
                    return self.send(202, result)
                if path == "/api/tasks/discover-start":
                    if task_service is None:
                        return self.send(503, {"error": "Task runtime is not configured"})
                    allowed = {"collection_type", "name", "description", "capture_workers", "source",
                               "start", "end", "request_budget", "max_candidates", "strategies",
                               "target_terms", "providers", "mode", "recent_days", "window_start",
                               "window_end"}
                    if not {"collection_type", "name", "source"} <= set(data) or set(data) - allowed:
                        raise ValueError("Invalid discovery task body")
                    discovery_fields = {"source", "start", "end", "request_budget", "max_candidates",
                                        "strategies", "target_terms", "providers", "mode", "recent_days",
                                        "window_start", "window_end"}
                    discovery = {key: value for key, value in data.items() if key in discovery_fields}
                    task = task_service.start_discovery(
                        data["collection_type"], data["name"], discovery,
                        description=data.get("description"),
                        capture_workers=data.get("capture_workers", TaskService.DEFAULT_CAPTURE_WORKERS),
                    )
                    return self.send(202, task)
                if path == "/api/review/label":
                    allowed = {"sample_id", "stage", "label", "comment", "expected_updated_at"}
                    if not {"sample_id", "stage", "label", "expected_updated_at"} <= set(data) or set(data) - allowed:
                        raise ValueError("Invalid label body")
                    sample_id = str(data["sample_id"])
                    if not _ID.fullmatch(sample_id):
                        raise ValueError("Invalid Sample ID")
                    expected = data["expected_updated_at"]
                    if expected is not None and (not isinstance(expected, str) or len(expected) > 64):
                        raise ValueError("Invalid expected label version")
                    result = repository.set_label(
                        int(sample_id), data["stage"], data["label"], data.get("comment"),
                        expected_updated_at=expected,
                    )
                    return self.send(200, result)
                if path == "/api/ml-dataset-export/invalidate":
                    if exporter is None:
                        return self.send(503, {"error": "ML exporter is not configured"})
                    if set(data) != {"preflight_operation_id"}:
                        raise ValueError("Invalid Preflight invalidation request")
                    operation_id = data["preflight_operation_id"]
                    if not isinstance(operation_id, str) or not re.fullmatch(r"[a-f0-9]{32}", operation_id):
                        raise ValueError("Invalid Preflight operation ID")
                    invalidate = getattr(exporter, "invalidate_preflight", None)
                    if invalidate:
                        invalidate(operation_id)
                    return self.send(200, {"invalidated": True})
                if path in ("/api/ml-dataset-export/preflight", "/api/ml-dataset-export/start"):
                    if exporter is None:
                        return self.send(503, {"error": "ML exporter is not configured"})
                    if path.endswith("/preflight"):
                        if data:
                            raise ValueError("Preflight does not accept selection quantities")
                        operation = exporter.start_preflight()
                    else:
                        if set(data) != {"preflight_operation_id"}:
                            raise ValueError("Export requires only a Preflight operation")
                        operation = exporter.start_export(data["preflight_operation_id"])
                    return self.send(202, operation)
                raise LookupError("Endpoint not found")
            except DuplicateOriginalURL as exc:
                return self.send(409, {"error": "Original URL already has a Sample in this Collection",
                                       "original_url": str(exc)})
            except LabelConflict as exc:
                current = exc.current
                if isinstance(current, dict):
                    current = {**current, "version": current.get("updated_at") or 0}
                return self.send(409, {"error": str(exc), "current": current})
            except KeyError as exc:
                return self.send(404, {"error": str(exc).strip("'")})
            except RuntimeError as exc:
                return self.send(409, {"error": str(exc)})
            except sqlite3.IntegrityError as exc:
                return self.send(409, {"error": str(exc)})
            except sqlite3.Error as exc:
                return self.send(503, {"error": str(exc)})
            except LookupError as exc:
                return self.send(404, {"error": str(exc)})
            except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
                return self.send(400, {"error": str(exc)})

        def do_DELETE(self):
            try:
                self.valid_host()
                allowed = {
                    f"http://127.0.0.1:{self.server.server_port}",
                    f"http://localhost:{self.server.server_port}",
                }
                if self.headers.get("Origin", "") not in allowed:
                    raise ValueError("Invalid Origin")
                parsed = urlparse(self.path)
                if parsed.path.rstrip("/") != "/api/review/label":
                    raise LookupError("Endpoint not found")
                query = parse_qs(parsed.query)
                sample_id = query.get("sample_id", [""])[-1]
                stage = query.get("stage", [""])[-1]
                if not _ID.fullmatch(sample_id):
                    raise ValueError("Invalid Sample ID")
                expected = query.get("expected_updated_at", [None])[-1]
                if expected is None or len(expected) > 64:
                    raise ValueError("Expected label version is required")
                repository.clear_label(int(sample_id), stage, expected_updated_at=expected)
                return self.send(200, {"sample_id": int(sample_id), "stage": stage, "label": None})
            except LabelConflict as exc:
                return self.send(409, {"error": str(exc), "current": exc.current})
            except LookupError as exc:
                return self.send(404, {"error": str(exc)})
            except sqlite3.Error as exc:
                return self.send(503, {"error": str(exc)})
            except (ValueError, TypeError, KeyError, OSError) as exc:
                return self.send(400, {"error": str(exc)})

        def log_message(self, *args):
            return

    return CoreHandler
