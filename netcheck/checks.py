import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Tuple

from . import platforms, web
from .models import FamilyPing, Report

IPV4_TARGETS = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4")
IPV6_TARGETS = (
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
)

MAX_WORKERS = 32


def targets_for(family: int) -> Tuple[str, ...]:
    if family == 4:
        return IPV4_TARGETS
    if family == 6:
        return IPV6_TARGETS
    raise ValueError("family must be 4 or 6")


def _verdict(report: Report, use_http: bool, use_ping: bool) -> Optional[bool]:
    signals: List[bool] = []

    if use_http:
        signals.extend(probe.ok for probe in report.http.values())
    if use_ping:
        signals.extend(item.ok > 0 for item in report.ping.values())

    if not signals:
        return None
    return any(signals)


def collect(
    families: Iterable[int],
    http_timeout: float = 8.0,
    ping_timeout: float = 3.0,
    use_http: bool = True,
    use_ping: bool = True,
    use_geo: bool = True,
) -> Report:
    family_list = tuple(sorted(set(families)))
    report = Report(families=family_list)
    started = time.perf_counter()

    tasks: Dict[Tuple[object, ...], object] = {}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        if use_http:
            for family in family_list:
                tasks[("http", family)] = pool.submit(web.fetch_details, family, http_timeout)

        if use_ping:
            for family in family_list:
                for target in targets_for(family):
                    tasks[("ping", family, target)] = pool.submit(
                        platforms.ping, target, family, ping_timeout
                    )

        results = {key: future.result() for key, future in tasks.items()}

    if use_http:
        for family in family_list:
            details, probe = results[("http", family)]
            report.http[family] = probe
            if use_geo and details is not None:
                if family == 4:
                    report.ipv4 = details
                else:
                    report.ipv6 = details

    if use_ping:
        for family in family_list:
            success = 0
            longest = 0.0
            mapping: Dict[str, bool] = {}

            for target in targets_for(family):
                outcome = results[("ping", family, target)]
                mapping[target] = outcome.ok
                if outcome.ok:
                    success += 1
                if outcome.elapsed > longest:
                    longest = outcome.elapsed

            report.ping[family] = FamilyPing(
                family=family,
                ok=success,
                total=len(mapping),
                elapsed=longest,
                targets=mapping,
            )

    report.elapsed = time.perf_counter() - started
    report.internet = _verdict(report, use_http, use_ping)
    return report
