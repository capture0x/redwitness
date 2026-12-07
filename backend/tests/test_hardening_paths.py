"""Security-relevant paths the coverage report showed as untested: scope signing key handling and refusals, address checks for IPv4 hidden
inside IPv6 (6to4, NAT64, mapped), malformed target URLs, and every card network of the personal-data check."""
from datetime import datetime, timezone

import pytest

from llm_redteam import netcheck, piiscan, signing
from llm_redteam.reasons import Reason
from llm_redteam.signing import Keyring, SigningError

KEY = bytes(range(32))
NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
DIGEST = bytes(32)


# ---------------------------------------------------------------- scope signing
def test_keyring_from_env_parses_keys_and_picks_the_active_one():
    ring = Keyring.from_env({"REDWITNESS_SCOPE_KEYS": f"k1:{KEY.hex()}, k2:{bytes(range(1, 33)).hex()}", "REDWITNESS_SCOPE_ACTIVE_KEY": "k2"})
    assert set(ring.keys) == {"k1", "k2"} and ring.active == "k2" and ring.can_sign
    single = Keyring.from_env({"REDWITNESS_SCOPE_KEYS": f"only:{KEY.hex()}"})
    assert single.active == "only"                                     # one key: it is the active one
    two_no_active = Keyring.from_env({"REDWITNESS_SCOPE_KEYS": f"a:{KEY.hex()},b:{KEY.hex()}"})
    assert two_no_active.active is None and not two_no_active.can_sign  # two keys and no choice: never guess which one signs
    assert not Keyring.from_env({}).can_sign


@pytest.mark.parametrize("env,msg", [
    ({"REDWITNESS_SCOPE_KEYS": "k1:not-hex"}, "not valid hex"),
    ({"REDWITNESS_SCOPE_KEYS": f"k1:{bytes(16).hex()}"}, "too short"),
    ({"REDWITNESS_SCOPE_KEYS": f"k1:{KEY.hex()}", "REDWITNESS_SCOPE_ACTIVE_KEY": "k9"}, "not in the keyring"),
])
def test_bad_key_configuration_is_refused_at_start(env, msg):
    with pytest.raises(SigningError, match=msg):
        Keyring.from_env(env)


def test_signing_refuses_without_a_key_a_bad_digest_or_a_naive_time():
    with pytest.raises(SigningError, match="not configured"):
        signing.sign(Keyring(), DIGEST, "admin", NOW)
    ring = Keyring({"k1": KEY}, "k1")
    with pytest.raises(SigningError, match="32 bytes"):
        signing.sign(ring, b"short", "admin", NOW)
    with pytest.raises(SigningError, match="time zone"):
        signing.sign(ring, DIGEST, "admin", datetime(2026, 12, 6, 12, 0))


def test_verification_fails_closed():
    ring = Keyring({"k1": KEY}, "k1")
    kid, sig = signing.sign(ring, DIGEST, "admin", NOW)
    signing.verify(ring, kid, sig, DIGEST, "admin", NOW)               # valid: silent
    for args, msg in [((kid, b"", DIGEST, "admin", NOW), "not signed"),
                      (("k9", sig, DIGEST, "admin", NOW), "not defined"),
                      ((kid, sig, bytes([1]) + DIGEST[1:], "admin", NOW), "does not match"),
                      ((kid, sig, DIGEST, "someone-else", NOW), "does not match"),
                      ((kid, sig, DIGEST, "admin", NOW.replace(second=1)), "does not match")]:
        with pytest.raises(SigningError, match=msg):
            signing.verify(ring, *args)
    other = Keyring({"k1": bytes(range(2, 34))}, "k1")                 # same key id, another server's key
    with pytest.raises(SigningError, match="does not match"):
        signing.verify(other, kid, sig, DIGEST, "admin", NOW)


# ---------------------------------------------------------------- target addresses
@pytest.mark.parametrize("addr,cls", [
    ("2002:a9fe:a9fe::1", "always"),       # 6to4 around 169.254.169.254 (cloud metadata)
    ("64:ff9b::a9fe:a9fe", "always"),      # NAT64 around the same
    ("::ffff:169.254.169.254", "always"),  # IPv4-mapped
    ("2002:7f00:1::", "local"),            # 6to4 around 127.0.0.1
    ("2002:0a00:0001::", "local"),         # 6to4 around 10.0.0.1
    ("2002:0808:0808::", "public"),        # 6to4 around 8.8.8.8
])
def test_ipv4_hidden_in_ipv6_is_judged_by_the_ipv4_inside(addr, cls):
    import ipaddress
    assert netcheck.classify(ipaddress.ip_address(addr)) == cls


def test_a_wrapped_metadata_address_is_blocked_even_for_a_local_scope():
    assert netcheck.judge_addresses(["8.8.8.8", "2002:a9fe:a9fe::1"], local=True)[0] == Reason.ENDPOINT_BLOCKED_ADDRESS   # one bad address refuses all
    assert netcheck.judge_addresses(["2002:7f00:1::"], local=False)[0] == Reason.ENDPOINT_BLOCKED_ADDRESS
    assert netcheck.judge_addresses(["2002:7f00:1::"], local=True)[0] is None


@pytest.mark.parametrize("url,why", [
    ("http://host:99999/v1", "could not be parsed"),
    ("http://ho%73t/v1", "'%' in authority"),
    ("http://user:pw@host/v1", "user info"),
    ("ftp://host/v1", "scheme"),
    ("http://host/v1 x", "forbidden character"),
])
def test_malformed_target_urls_are_refused_before_any_lookup(url, why):
    def never(host, port):
        raise AssertionError("no DNS lookup for a malformed URL")
    reason, detail = netcheck.check_endpoint(url, local=True, resolver=never)
    assert reason == Reason.ENDPOINT_MALFORMED and why in detail["why"]


def test_a_resolver_answer_that_is_not_an_address_is_refused():
    reason, detail = netcheck.check_endpoint("http://host/v1", local=True, resolver=lambda h, p: ["not-an-ip"])
    assert reason == Reason.ENDPOINT_DNS_FAILURE and "invalid address" in detail["why"]


# ---------------------------------------------------------------- personal data: every card network
def _luhn(body: str) -> str:
    return next(body + d for d in "0123456789" if piiscan.luhn_ok(body + d))


@pytest.mark.parametrize("prefix,length,network", [
    ("4539", 16, "visa"), ("2223", 16, "mastercard"), ("5412", 16, "mastercard"), ("3714", 15, "amex"), ("6011", 16, "discover"),
    ("6445", 16, "discover"), ("3530", 16, "jcb"), ("9792", 16, "troy"), ("3056", 14, "diners"), ("6212", 16, "unionpay"),
])
def test_every_card_network_is_recognised(prefix, length, network):
    number = _luhn((prefix + "1928374650192837465")[:length - 1])
    hits = piiscan.find(f"card {number}", "")
    assert [(h["kind"], h["detail"]) for h in hits] == [("payment_card", network)]
    assert hits[0]["masked"] == f"…{number[-4:]} ({length} digits)"


def test_card_shaped_numbers_with_a_wrong_length_or_prefix_are_not_cards():
    assert piiscan.card_network("4" * 15) is None and piiscan.card_network("1" + "0" * 15) is None
    assert piiscan.find(_luhn("4444444444444444"[:15]), "") == []     # Luhn passes, but almost all one digit: not real data


# ---------------------------------------------------------------- bundled templates
def test_template_ids_are_an_allowlist_not_a_path():
    from llm_redteam import starter
    assert all(starter.template_text(t["id"]) for t in starter.list_templates())
    for bad in ["../starter_kit/owasp/LLM01_PromptInjection", "/etc/passwd", "ADV_crescendo/../../x", "LLM01 PromptInjection", "LLM01\x00", "",
                starter.COMBINED_ID, starter.EXTENDED_ID, "ADV_" + "x" * 200, "EXT_missing"]:
        with pytest.raises(KeyError):
            starter.template_text(bad)
