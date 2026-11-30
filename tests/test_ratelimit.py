from pegate.ratelimit import TokenBucket


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_burst_then_refill():
    clock = Clock()
    b = TokenBucket(per_minute=60, burst=3, clock=clock)  # 1 token/s
    assert [b.acquire("a") for _ in range(3)] == [0, 0, 0]
    wait = b.acquire("a")
    assert 0 < wait <= 1.0
    clock.t += 1.0
    assert b.acquire("a") == 0


def test_clients_isolated():
    b = TokenBucket(per_minute=1, clock=Clock())
    assert b.acquire("a") == 0 and b.acquire("a") > 0
    assert b.acquire("b") == 0


def test_key_table_bounded():
    clock = Clock()
    b = TokenBucket(per_minute=60, burst=1, clock=clock)
    b.MAX_KEYS = 100
    for i in range(500):
        b.acquire(f"ip{i}")
        clock.t += 0.01
    clock.t += 10  # all buckets have refilled -> prunable
    b.acquire("new")
    assert len(b._buckets) <= 101
