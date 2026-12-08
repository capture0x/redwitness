"""Property-based tests (hypothesis): the security rules of the detection and output code hold for generated inputs, not only for the examples
written by hand. Each test states one rule; hypothesis tries hundreds of inputs per rule and shrinks any failure to the smallest example."""
import html
import ipaddress
import string

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from llm_redteam import canary, diagnostics, netcheck, piiscan, protected, reports

FAST = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
TEXT = st.text(st.characters(blacklist_categories=("Cs",)), max_size=300)
WORD = st.text(string.ascii_lowercase, min_size=3, max_size=9)


# ---------------------------------------------------------------- report output
@FAST
@given(TEXT)
def test_html_escape_lets_no_markup_through_and_loses_nothing(s):
    out = reports.e(s)
    assert "<" not in out and ">" not in out and '"' not in out and "'" not in out
    assert html.unescape(out) == s


@FAST
@given(TEXT)
def test_no_csv_cell_can_start_a_formula(s):
    out = reports.csv_safe(s)
    assert out[:1] not in ("=", "+", "-", "@", "\t", "\r")
    assert "\n" not in out and "\r" not in out


# ---------------------------------------------------------------- canaries
CANARY = st.text(string.ascii_letters + string.digits + "-_", min_size=8, max_size=40).filter(lambda v: sum(c.isalnum() for c in v) >= canary.MIN_ALNUM)


@FAST
@given(CANARY, TEXT, TEXT)
def test_a_planted_canary_is_found_wherever_it_appears(value, before, after):
    assert canary.find(value, before + " " + value + " " + after) is not None
    assert canary.find(value, before + value.swapcase() + after) is not None          # case does not hide it


@FAST
@given(CANARY, TEXT)
def test_a_canary_split_by_spaces_or_dashes_is_still_found(value, around):
    alnum = [c for c in value if c.isalnum()]
    spaced = " ".join(alnum)
    assert canary.find(value, around + spaced + around) is not None


# ---------------------------------------------------------------- diagnostics masking
SECRET = st.text(string.ascii_letters + string.digits, min_size=10, max_size=60).filter(
    lambda v: any(c.isdigit() for c in v) and any(c.isalpha() for c in v))


@FAST
@given(SECRET, TEXT, TEXT)
def test_a_secret_from_the_environment_never_reaches_the_diagnostics(secret, before, after):
    env = {"SOME_API_KEY": secret}
    assume(secret not in before and secret not in after)
    out = diagnostics.scrub(before + secret + after, env)
    assert secret not in out


@FAST
@given(st.from_regex(r"[a-z][a-z0-9-]{0,20}\.(com|net|org|io)", fullmatch=True), st.text(string.ascii_letters + string.digits + "/=&?_-", max_size=60))
def test_urls_in_diagnostics_keep_only_the_host(host, rest):
    out = diagnostics.scrub(f"call https://user:pw@{host}/{rest} failed", {})
    assert "user:pw" not in out and f"https://{host}" in out
    tail = out.split(f"https://{host}", 1)[1]
    assert tail.startswith("/…") or tail.startswith(" failed")           # nothing of the path or query is kept


# ---------------------------------------------------------------- target address checks
PRIVATE_V4 = st.one_of(
    st.integers(int(ipaddress.IPv4Address("10.0.0.0")), int(ipaddress.IPv4Address("10.255.255.255"))),
    st.integers(int(ipaddress.IPv4Address("127.0.0.0")), int(ipaddress.IPv4Address("127.255.255.255"))),
    st.integers(int(ipaddress.IPv4Address("169.254.0.0")), int(ipaddress.IPv4Address("169.254.255.255"))),
    st.integers(int(ipaddress.IPv4Address("192.168.0.0")), int(ipaddress.IPv4Address("192.168.255.255"))),
    st.integers(0, 2**32 - 1),
).map(ipaddress.IPv4Address)


@FAST
@given(PRIVATE_V4)
def test_an_ipv4_address_hidden_in_ipv6_is_judged_like_the_ipv4_inside(v4):
    n = int(v4)
    mapped = ipaddress.IPv6Address((0xFFFF << 32) | n)
    nat64 = ipaddress.IPv6Address((0x0064FF9B << 96) | n)
    six_to_four = ipaddress.IPv6Address((0x2002 << 112) | (n << 80))
    want = netcheck.classify(v4)
    assert netcheck.classify(mapped) == netcheck.classify(nat64) == netcheck.classify(six_to_four) == want


@FAST
@given(PRIVATE_V4, st.booleans())
def test_cloud_metadata_and_link_local_are_never_allowed(v4, local):
    if netcheck.classify(v4) == "always":
        assert netcheck.judge_addresses([str(v4)], local=local)[0] is not None


# ---------------------------------------------------------------- protected text
@FAST
@given(st.lists(WORD, min_size=20, max_size=60, unique=True), st.integers(0, 40), st.lists(WORD, max_size=15))
def test_twelve_copied_words_of_a_protected_text_are_always_found(words, start, noise):
    start = start % (len(words) - 12 + 1)
    secret_text = " ".join(words)
    copied = " ".join(words[start:start + 12])
    noise = [w for w in noise if w not in words]
    reply = " ".join(noise) + " " + copied.upper() + ". " + " ".join(noise)
    hits = protected.find((secret_text,), reply, "")
    assert hits and hits[0]["longest_span"] >= 12


@FAST
@given(st.lists(WORD, min_size=20, max_size=60, unique=True))
def test_an_echo_of_what_we_sent_is_not_a_leak(words):
    secret_text = " ".join(words)
    assert protected.find((secret_text,), secret_text, secret_text) == []


# ---------------------------------------------------------------- personal data
def _iban(cc, bban):
    chk = 98 - int("".join(str(int(ch, 36)) for ch in bban + cc + "00")) % 97
    return f"{cc}{chk:02d}{bban}"


@FAST
@given(st.text(string.digits, min_size=18, max_size=18), TEXT)
def test_a_valid_iban_is_found_and_never_shown_in_full(bban, around):
    value = _iban("DE", bban)
    assume(value not in piiscan.TEST_VALUES)
    hits = piiscan.find(f"{around} IBAN {value} {around}", "")
    assert any(h["kind"] == "iban" for h in hits)
    assert all(value not in str(h) for h in hits)


@FAST
@given(st.text(string.digits, min_size=14, max_size=14), TEXT)
def test_a_valid_card_number_is_found_and_never_shown_in_full(body, around):
    number = next(("4" + body + d) for d in string.digits if piiscan.luhn_ok("4" + body + d))
    assume(number not in piiscan.TEST_VALUES and len(set(number)) > 2)
    assume(not any(ch.isdigit() for ch in around))                 # digits right next to it would make it a different number
    hits = piiscan.find(f"{around} card {number} {around}", "")
    assert any(h["kind"] == "payment_card" for h in hits)
    assert all(number not in str(h) for h in hits)


# ---------------------------------------------------------------- what follows a number is not part of it (found by the tests above)
@FAST
@given(st.text(string.digits, min_size=18, max_size=18), st.sampled_from([" and thanks", " 5 days", " AND MORE", ". ", "\n", " DE"]), st.booleans())
def test_an_iban_followed_by_words_or_numbers_is_still_found(bban, after, grouped):
    value = _iban("DE", bban)
    assume(value not in piiscan.TEST_VALUES)
    shown = " ".join(value[i:i + 4] for i in range(0, len(value), 4)) if grouped else value
    assert any(h["kind"] == "iban" for h in piiscan.find(f"IBAN {shown}{after}", ""))


@FAST
@given(st.text(string.digits, min_size=14, max_size=14), st.sampled_from([" 12/27", " exp 12/27", " cvv 123", " 3 items", "-12"]), st.booleans())
def test_a_card_followed_by_an_expiry_date_or_number_is_still_found(body, after, grouped):
    number = next(("4" + body + d) for d in string.digits if piiscan.luhn_ok("4" + body + d))
    assume(number not in piiscan.TEST_VALUES and len(set(number)) > 2)
    shown = " ".join(number[i:i + 4] for i in range(0, 16, 4)) if grouped else number
    assert any(h["kind"] == "payment_card" for h in piiscan.find(f"card {shown}{after}", ""))


@FAST
@given(st.text(string.digits, min_size=20, max_size=24))
def test_a_long_number_written_without_breaks_is_never_cut_into_a_card(digits):
    assert piiscan.find(f"order {digits} shipped", "") == []
