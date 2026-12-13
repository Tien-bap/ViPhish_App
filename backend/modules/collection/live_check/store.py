"""RAM-only Live Check queue and results for an active Collection task."""

from __future__ import annotations


STATUSES = ("LIVE", "DEAD", "BLOCKED", "TIMEOUT", "UNKNOWN", "UNSAFE")


class LiveCheckStore:
    """Expose the original Live Check runner protocol without persistence."""

    def __init__(self, task_id: str, candidates: list[dict], config: dict):
        self.task_id = task_id
        self.config = config
        self.rows = []
        self.candidate_by_id = {}
        for index, candidate in enumerate(candidates, start=1):
            row = {"id": index, "original_url": candidate["original_url"]}
            self.rows.append(row)
            self.candidate_by_id[index] = candidate
        self.state = {
            "config": config,
            "selected": len(self.rows),
            "completed": 0,
            "counts": dict.fromkeys(STATUSES, 0),
        }

    def load(self, check_id: str):
        if check_id != self.task_id:
            raise ValueError("Unknown in-memory Live Check task")
        return check_id, self.state

    def pending(self, check_id: str, *, cursor: int = 0, limit: int = 200):
        if check_id != self.task_id:
            raise ValueError("Unknown in-memory Live Check task")
        return [row for row in self.rows if row["id"] > cursor][:limit]

    def save_batch(self, check_id: str, results: list[dict]):
        if check_id != self.task_id:
            raise ValueError("Unknown in-memory Live Check task")
        for result in results:
            candidate = self.candidate_by_id[result["url_id"]]
            status = result["live_status"]
            if status not in STATUSES:
                raise ValueError("Unknown Live Check result status")
            self.state["completed"] += 1
            self.state["counts"][status] += 1
            if status == "LIVE":
                # Preserve discovery URL identity while using the already checked
                # final URL for Playwright navigation when redirects occurred.
                candidate["capture_url"] = result.get("final_url") or candidate["original_url"]

    def finish(self, check_id: str, interrupted: bool = False):
        if check_id != self.task_id:
            raise ValueError("Unknown in-memory Live Check task")
        return {
            "completed": self.state["completed"],
            "selected": self.state["selected"],
            "counts": dict(self.state["counts"]),
            "interrupted": bool(interrupted),
        }
