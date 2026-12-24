from llm_security_gateway.ratelimit import RateLimiter


class FakeClock:
    """A clock the test controls, so we never have to actually wait."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_allows_requests_up_to_the_limit():
    limiter = RateLimiter(limit=3, clock=FakeClock())
    results = [limiter.check("juan") for _ in range(3)]
    assert all(r.allowed for r in results)
    assert [r.remaining for r in results] == [2, 1, 0]


def test_blocks_the_request_over_the_limit():
    limiter = RateLimiter(limit=2, clock=FakeClock())
    limiter.check("juan")
    limiter.check("juan")
    result = limiter.check("juan")
    assert not result.allowed
    assert result.retry_after == 60


def test_window_slides_and_frees_capacity():
    clock = FakeClock()
    limiter = RateLimiter(limit=1, window_seconds=60, clock=clock)
    assert limiter.check("juan").allowed
    clock.now += 30
    assert not limiter.check("juan").allowed
    clock.now += 31
    assert limiter.check("juan").allowed


def test_clients_have_separate_limits():
    limiter = RateLimiter(limit=1, clock=FakeClock())
    assert limiter.check("juan").allowed
    assert not limiter.check("juan").allowed
    assert limiter.check("pedro").allowed
