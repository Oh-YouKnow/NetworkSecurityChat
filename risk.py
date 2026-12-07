
import time
import threading
from collections import deque

RISK_WEIGHTS = {
    "INVALID_SESSION_ID": 3,
    "STALE_MESSAGE": 2,
    "INVALID_MAC": 5,
    "MALFORMED_MESSAGE": 1,
    "FAILED_CONNECTION": 2,
    "HIGH_CONNECTION_RATE": 4
}

class RiskMonitor:
    def __init__(
        self,
        weights,
        risk_window=60,
        risk_threshold=10,
        cooldown_threshold=20,
        cooldown_period=120,
        test_migration_delay=None
    ):
        self.weights = weights
        self.risk_window = risk_window
        self.risk_threshold = risk_threshold
        self.cooldown_threshold = cooldown_threshold
        self.cooldown_period = cooldown_period

        self.events = deque()
        self.last_migration = None

        self.lock = threading.Lock()

        self.test_migration_time = (
            time.time() + test_migration_delay
            if test_migration_delay is not None
            else None
        )
        self.test_migration_triggered = False

    def record_event(self, event_type):
        print("bad message recieved")
        if event_type not in self.weights:
            return

        with self.lock:
            self.events.append((time.time(), event_type))

    def get_risk_score(self):
        current_time = time.time()
        cutoff = current_time - self.risk_window

        with self.lock:
            while self.events and self.events[0][0] < cutoff:
                self.events.popleft()

            return sum(
                self.weights[event_type]
                for timestamp, event_type in self.events
            )

    def should_migrate(self):
        with self.lock:
            if (
                self.test_migration_time is not None
                and not self.test_migration_triggered
                and time.time() >= self.test_migration_time
            ):
                self.test_migration_triggered = True
                return True
        risk_score = self.get_risk_score()

        with self.lock:
            if self.last_migration is not None:
                cooldown_active = (
                    time.time() - self.last_migration < self.cooldown_period
                )
            else:
                cooldown_active = False

        threshold = (
            self.cooldown_threshold
            if cooldown_active
            else self.risk_threshold
        )

        return risk_score >= threshold

    def migration_succeeded(self):
        with self.lock:
            self.last_migration = time.time()
