import pytest

from csp_gateway import get_counter


@pytest.mark.benchmark(group="id-generator")
def test_get_counter(benchmark):
    benchmark(get_counter)


@pytest.mark.benchmark(group="id-generator")
def test_counter_next(benchmark):
    benchmark(get_counter().next)
