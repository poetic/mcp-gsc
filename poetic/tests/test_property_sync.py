"""Tests for the Search Console property sync (no Google calls)."""

from __future__ import annotations

import asyncio
import json

import pytest

from poetic import property_sync as ps


def _resource(identifier: str, kind: str) -> dict:
    return {"id": "x", "site": {"identifier": identifier, "type": kind}, "owners": []}


class FakeClient:
    def __init__(self, resources, levels, fail_on=()):
        self.resources = resources
        self.levels = dict(levels)
        self.fail_on = set(fail_on)
        self.added: list[str] = []

    def verified_resources(self):
        return self.resources

    def property_levels(self):
        return dict(self.levels)

    def add_property(self, site_url):
        if site_url in self.fail_on:
            raise RuntimeError("boom")
        self.added.append(site_url)
        self.levels[site_url] = "siteOwner"


def test_site_url_for_each_type():
    assert ps.site_url_for(_resource("https://www.a.com/", "SITE")) == "https://www.a.com/"
    assert ps.site_url_for(_resource("a.com", "INET_DOMAIN")) == "sc-domain:a.com"
    assert ps.site_url_for(_resource("a.com", "ANDROID_APP")) is None
    assert ps.site_url_for({"site": {}}) is None


def test_sync_adds_only_missing_or_unverified():
    client = FakeClient(
        resources=[
            _resource("https://have.com/", "SITE"),
            _resource("new.com", "INET_DOMAIN"),
            _resource("https://unverified.com/", "SITE"),
            _resource("new.com", "INET_DOMAIN"),  # duplicate
        ],
        levels={"https://have.com/": "siteOwner", "https://unverified.com/": ps.UNVERIFIED},
    )
    added = ps.sync_once(client)
    assert added == ["sc-domain:new.com", "https://unverified.com/"]
    assert client.added == added


def test_sync_never_touches_properties_it_does_not_own():
    client = FakeClient(resources=[], levels={"https://other.com/": ps.UNVERIFIED})
    assert ps.sync_once(client) == []
    assert client.added == []


def test_sync_continues_after_one_failure(caplog):
    client = FakeClient(
        resources=[_resource("https://bad.com/", "SITE"), _resource("https://good.com/", "SITE")],
        levels={},
        fail_on={"https://bad.com/"},
    )
    assert ps.sync_once(client) == ["https://good.com/"]
    assert "Could not add Search Console property https://bad.com/" in caplog.text


def test_interval_from_env():
    assert ps.interval_minutes_from_env({}) == 5
    assert ps.interval_minutes_from_env({"POETIC_PROPERTY_SYNC_MINUTES": "0"}) == 0
    assert ps.interval_minutes_from_env({"POETIC_PROPERTY_SYNC_MINUTES": "15"}) == 15
    for bad in ("-1", "five"):
        with pytest.raises(ValueError):
            ps.interval_minutes_from_env({"POETIC_PROPERTY_SYNC_MINUTES": bad})


def test_from_env_off_without_key_or_when_disabled():
    assert ps.from_env({}) is None
    assert ps.from_env({"POETIC_PROPERTY_SYNC_MINUTES": "0", "GSC_CREDENTIALS": "{}"}) is None
    assert ps.from_env({"GSC_CREDENTIALS": "not json"}) is None
    assert ps.from_env({"GSC_CREDENTIALS": json.dumps({"type": "authorized_user"})}) is None


def test_run_forever_retries_after_errors():
    calls = {"factory": 0}
    client = FakeClient(resources=[_resource("https://a.com/", "SITE")], levels={})

    def factory():
        calls["factory"] += 1
        if calls["factory"] == 1:
            raise RuntimeError("API disabled")
        return client

    sync = ps.PropertySync(factory, interval_seconds=0.01, first_run_delay_seconds=0)

    async def run():
        task = asyncio.create_task(sync.run_forever())
        for _ in range(200):
            if client.added:
                break
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert calls["factory"] == 2
    assert client.added == ["https://a.com/"]
