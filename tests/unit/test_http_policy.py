# SPDX-FileCopyrightText: 2027 Jiri Vyskocil
# SPDX-License-Identifier: Apache-2.0

"""Names add a second check to Shield-admitted web traffic."""

from pathlib import Path

import pytest

from terok_shield import allows_http
from terok_shield.state import StateBundle, write_name_resolution

from ..testnet import (
    ALLOWED_TARGET_HTTPS_PORT as HTTPS,
    ALLOWED_TARGET_IPS,
    AWS_IMDS_V4,
    BLOCKED_DOMAIN,
    IPV6_CLOUDFLARE,
    LAN_HOST,
    PINNED_PORT,
    TEST_DOMAIN,
    TEST_DOMAIN_ATTACK,
    VAULT_HOST,
    VAULT_PARENT_DOMAIN,
    VAULT_SUBDOMAIN,
)

FIRST, SECOND = ALLOWED_TARGET_IPS


@pytest.fixture
def bundle(tmp_path: Path) -> StateBundle:
    policy = StateBundle(tmp_path)
    policy.ensure_dirs()
    return policy


def test_authority_follows_shield_and_live_overlay(bundle: StateBundle) -> None:
    sd = bundle.state_dir
    bundle.write_tier("provider_allow", f"+*.{VAULT_PARENT_DOMAIN}\n")
    assert allows_http(sd, VAULT_SUBDOMAIN.upper(), FIRST, HTTPS)
    assert not allows_http(sd, BLOCKED_DOMAIN, FIRST, HTTPS)
    assert not allows_http(sd, FIRST, FIRST, HTTPS)
    bundle.overlay_set("-", VAULT_HOST)
    assert not allows_http(sd, VAULT_SUBDOMAIN, FIRST, HTTPS)
    bundle.overlay_set("+", VAULT_SUBDOMAIN)
    assert allows_http(sd, VAULT_SUBDOMAIN, FIRST, HTTPS)
    bundle.write_tier("security_deny", f"-{FIRST}\n")
    assert not allows_http(sd, VAULT_SUBDOMAIN, FIRST, HTTPS)
    bundle.write_tier("override", f"+{VAULT_SUBDOMAIN}\n")
    assert allows_http(sd, VAULT_SUBDOMAIN, FIRST, HTTPS)
    bundle.write_tier("override", f"+{VAULT_SUBDOMAIN} %expires=2000-01-01\n")
    assert not allows_http(sd, VAULT_SUBDOMAIN, FIRST, HTTPS)


def test_pins_match_only_authorized_address_and_port(bundle: StateBundle) -> None:
    sd = bundle.state_dir
    bundle.write_tier(
        "project_allow", f"+{TEST_DOMAIN}:{HTTPS}\n+{IPV6_CLOUDFLARE}\n+{FIRST}:{HTTPS}\n"
    )
    write_name_resolution(bundle.project_resolved, {TEST_DOMAIN: [FIRST]})
    assert allows_http(sd, TEST_DOMAIN, FIRST, HTTPS)
    assert not allows_http(sd, TEST_DOMAIN, SECOND, HTTPS)
    assert not allows_http(sd, TEST_DOMAIN, FIRST, PINNED_PORT)
    assert allows_http(sd, FIRST, FIRST, HTTPS)
    assert not allows_http(sd, FIRST, SECOND, HTTPS)
    assert allows_http(sd, IPV6_CLOUDFLARE, IPV6_CLOUDFLARE, HTTPS)


def test_floor_and_malformed_targets_never_open(bundle: StateBundle) -> None:
    sd = bundle.state_dir
    assert not allows_http(sd, TEST_DOMAIN, FIRST, HTTPS)
    bundle.write_tier("override", f"+{TEST_DOMAIN}\n")
    for address in (AWS_IMDS_V4, LAN_HOST, TEST_DOMAIN, ""):
        assert not allows_http(sd, TEST_DOMAIN, address, HTTPS)
    for name in (TEST_DOMAIN_ATTACK, f"*.{TEST_DOMAIN}", "", f"{TEST_DOMAIN}:{HTTPS}"):
        assert not allows_http(sd, name, FIRST, HTTPS)
