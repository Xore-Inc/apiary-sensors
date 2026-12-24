"""The tanner store: one hardened Redis without a published port or a volume."""

from pathlib import Path

import yaml

ADDON = Path(__file__).resolve().parents[1]
STACK = yaml.safe_load((ADDON / "stack.yml").read_text())
STORE = yaml.safe_load((ADDON / "companions/tanner-redis/stack.yml").read_text())
REDIS = STORE["services"]["redis"]
IMAGES = ADDON / "images"


def test_one_replica_that_stops_before_the_next_starts():
    deploy = REDIS["deploy"]
    assert deploy["placement"]["constraints"] == ["node.hostname == supermicro"]
    assert deploy["replicas"] in (0, 1)
    assert deploy["endpoint_mode"] == "dnsrr"
    assert deploy["update_config"]["order"] == deploy["rollback_config"]["order"] == "stop-first"
    assert deploy["labels"]["apiary.pause"] == "never"


def test_no_port_and_an_internal_encrypted_overlay():
    # 6379 on the host is a decoy port.
    assert "ports" not in REDIS
    assert REDIS["networks"] == {"store": {"aliases": ["tanner_redis"]}}
    net = STORE["networks"]["store"]
    assert net["internal"]
    assert "encrypted" in net["driver_opts"]


def test_hardened_and_without_a_volume():
    assert REDIS["read_only"] is True
    assert REDIS["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in REDIS["security_opt"]
    assert "tmpfs" not in REDIS  # Arcane drops the short form
    assert "volumes" not in REDIS and "volumes" not in STORE


def test_the_flags_are_those_of_redis_conf():
    dockerfile = (IMAGES / "tanner-redis/Dockerfile").read_text().splitlines()
    (base,) = [line.split()[1] for line in dockerfile if line.startswith("FROM ")]
    assert REDIS["image"] == base
    assert REDIS["user"] == "redis"
    conf = {}
    for line in (IMAGES / "tanner-redis/redis.conf").read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.strip().partition(" ")
            conf[key] = value.strip().strip('"')
    command = REDIS["command"]
    assert command[0] == "redis-server"
    flags = dict(zip([c[2:] for c in command[1::2]], command[2::2], strict=True))
    assert flags == conf


def test_only_the_services_that_need_the_store_join_it():
    assert STACK["networks"]["redis_store"] == {"external": True, "name": "tanner-redis_store"}
    services = STACK["services"]
    for name in ("tanner", "tanner_api", "tanner_web"):
        assert "redis_store" in services[name]["networks"], name
    assert "redis_store" not in services["tanner_phpox"]["networks"]
    config = yaml.safe_load((IMAGES / "tanner/config.yaml").read_text())
    assert config["REDIS"]["host"] == "tanner_redis"
