"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Ingestion Pipeline: Simulates log collection, queue management, and delivery
"""
import time
import random
from datetime import datetime
from typing import Dict, List, Optional
from collections import deque


class IngestionPipeline:
    """
    Simulates the log ingestion pipeline:
    Collectors -> Queue -> Processing -> Normalization -> Storage
    
    Simulates pipeline failures as root cause of blind spots.
    """
    def __init__(self):
        self.status = "healthy"  # healthy, degraded, error, down
        self.queue_depth = 0
        self.max_queue_depth = 50000
        self.processing_rate = 0
        self.latency_ms = 0
        self.error_message = ""
        self.events_processed = 0
        self.events_failed = 0
        self.backlog_events = deque()

        # Per-source tracking
        self.source_latencies: Dict[str, List[float]] = {}
        self.source_throughput: Dict[str, int] = {}

        self.start_time = time.time()

    def add_event(self, event: Dict, source_id: str) -> bool:
        """Add event to pipeline for processing"""
        if self.status == "down":
            self.events_failed += 1
            return False

        self.queue_depth += 1
        start = time.time()

        try:
            # Simulate processing
            if self.status == "error":
                self.events_failed += 1
                self.queue_depth = max(0, self.queue_depth - 1)
                return False

            # Process the event (simulated)
            process_time = random.uniform(0.001, 0.01)
            time.sleep(process_time)

            elapsed = (time.time() - start) * 1000  # ms
            self.latency_ms = elapsed

            self.queue_depth = max(0, self.queue_depth - 1)
            self.events_processed += 1
            self.processing_rate = self.events_processed / max(time.time() - self.start_time, 1)

            # Track per-source latency
            self.source_latencies.setdefault(source_id, []).append(elapsed)
            self.source_throughput[source_id] = self.source_throughput.get(source_id, 0) + 1

            # Check queue depth
            if self.queue_depth > self.max_queue_depth * 0.8:
                self.status = "degraded"
                self.error_message = f"Queue depth approaching max: {self.queue_depth}/{self.max_queue_depth}"

            return True

        except Exception as e:
            self.events_failed += 1
            self.queue_depth = max(0, self.queue_depth - 1)
            self.error_message = str(e)
            return False

    def simulate_backlog(self, amount: int = 10000) -> Dict:
        """Simulate a queue backlog that causes ingestion pipeline errors"""
        self.queue_depth += amount
        self.status = "degraded"
        self.error_message = f"Queue backlog: {self.queue_depth} events pending"
        return {
            "backlog_added": amount,
            "current_depth": self.queue_depth,
            "max_depth": self.max_queue_depth,
            "status": self.status
        }

    def clear_backlog(self) -> Dict:
        """Clear the queue backlog"""
        self.queue_depth = 0
        self.status = "healthy"
        self.error_message = ""
        return {"backlog_cleared": True, "status": self.status}

    def get_metrics(self) -> Dict:
        return {
            "status": self.status,
            "queue_depth": self.queue_depth,
            "max_queue_depth": self.max_queue_depth,
            "latency_ms": round(self.latency_ms, 2),
            "events_processed": self.events_processed,
            "events_failed": self.events_failed,
            "processing_rate_per_sec": round(self.processing_rate, 2),
            "error_message": self.error_message,
            "uptime_seconds": round(time.time() - self.start_time, 1),
            "source_throughput": dict(self.source_throughput)
        }
