"""The canarytokens store: one hardened Redis without a published port, on an internal overlay."""

from pathlib import Path

import yaml

ADDON = Path(__file__).resolve().parents[1]
STACK = yaml.safe_load((ADDON / "stack.yml").read_text())
STORE = yaml.safe_load((ADDON / "companions/canarytokens-redis/stack.yml").read_text())
REDIS = STORE["services"]["redis"]


def test_one_replica_that_stops_before_the_next_starts():
    deploy = REDIS["deploy"]
    assert deploy["placement"]["constraints"] == ["node.hostname == supermicro"]
    assert deploy["replicas"] in (0, 1)
    assert deploy["endpoint_mode"] == "dnsrr"
    assert deploy["update_config"]["order"] == deploy["rollback_config"]["order"] == "stop-first"
    assert deploy["labels"]["apiary.pause"] == "unit"


def test_no_port_and_an_internal_encrypted_overlay():
    # 6379 on the host is a decoy port.
    assert "ports" not in REDIS
    assert REDIS["networks"] == ["store"]
    net = STORE["networks"]["store"]
    assert net["internal"] and net["attachable"]
    assert "encrypted" in net["driver_opts"]


def test_hardened():
    assert REDIS["read_only"] is True
    assert REDIS["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in REDIS["security_opt"]
    assert "tmpfs" not in REDIS  # Arcane drops the short form


def test_only_the_services_that_need_the_store_join_it():
    assert STACK["networks"]["redis_store"] == {
        "external": True,
        "name": "canarytokens-redis_store",
    }
    services = STACK["services"]
    for name in ("frontend", "switchboard", "http-router"):
        assert "redis_store" in services[name]["networks"], name
    assert "redis_store" not in services["adapter"]["networks"]
    assert services["http-router"]["environment"]["REDIS_ADDR"] == "canarytokens-redis_redis:6379"


def test_every_webhook_name_in_an_issued_token_resolves():
    aliases = STACK["services"]["adapter"]["networks"]["canary"]["aliases"]
    assert set(aliases) == {"canarytokens-adapter", "canarytokens-adapter.internal"}
