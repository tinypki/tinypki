import pytest
from pydantic import TypeAdapter

from app.internal.duration import parse_duration, shorter_duration, to_go_duration
from app.internal.san_utils import canonical_san, map_san, unmap_sans
from app.internal.validators import Duration, EmailStr, GoDuration, ObjectName, validate_phone_number, validate_subject_alt_name
from .certificates import make_certificate


@pytest.mark.parametrize("text, seconds", [
    ("24h", 86400), ("2h45m", 9900), ("300ms", 0.3), ("1.5h", 5400), ("-1h30m", -5400), ("90d", 90 * 86400),
    ("1y", 365 * 86400), ("1y1d", 366 * 86400), ("0", 0), ("+5s", 5), (".5m", 30), ("2us", 2e-6), ("2µs", 2e-6)])
def test_parse_duration(text, seconds):
    assert parse_duration(text) == pytest.approx(seconds)


@pytest.mark.parametrize("text", ["", "5", "h", "1w", "1h ", " 1h", "1h-5m", "1,5h", "--1h", "1H", "."])
def test_parse_duration_refuses(text):
    with pytest.raises(ValueError):
        parse_duration(text)


@pytest.mark.parametrize("text, go", [
    ("90d", "2160h"), ("1y", "8760h"), ("1.5d", "36h"), ("1d12h", "24h12h"), ("-1m", "-1m"), ("300ms", "300ms"), ("100y", "876000h")])
def test_to_go_duration(text, go):
    assert to_go_duration(text) == go
    # the same time, whoever reads it
    assert parse_duration(go) == parse_duration(text)


def test_shorter_duration_keeps_the_notation():
    assert shorter_duration("1y", "90d") == "90d"
    assert shorter_duration("24h", "1d1h") == "24h"


@pytest.mark.parametrize("value", ["12h", "90d", "100y", " 1h "])
def test_validity(value):
    assert TypeAdapter(Duration).validate_python(value) == value.strip()


@pytest.mark.parametrize("value", ["0", "-1h", "101y", "soon"])
def test_validity_refuses(value):
    with pytest.raises(ValueError):
        TypeAdapter(Duration).validate_python(value)


def test_go_duration_has_no_days():
    assert TypeAdapter(GoDuration).validate_python("-1m") == "-1m"

    with pytest.raises(ValueError):
        TypeAdapter(GoDuration).validate_python("1d")


@pytest.mark.parametrize("san, stored", [
    ("dns:example.com", "dns:example.com"), ("DNS:example.com", "dns:example.com"), (" dns:*.example.com ", "dns:*.example.com"),
    ("ip:2001:DB8::1", "ip:2001:db8::1"), ("ip:10.0.0.1", "ip:10.0.0.1"), ("email:a.b+c@example.com", "email:a.b+c@example.com"),
    ("uri:spiffe://example.com/x", "uri:spiffe://example.com/x")])
def test_subject_alt_name(san, stored):
    assert validate_subject_alt_name(san) == stored


@pytest.mark.parametrize("san", [
    "example.com", "dns:", "dns:a b", "dns:-a.com", "dns:a..b", "dns:a.com\nb", "dns:" + "a." * 127 + "com", "dns:exämple.com",
    "ip:10.0.0", "ip:1.2.3.4/24", "uri:nothing", "rid:1.2.3",
    # another program could find another recipient in these
    'email:"a b"@example.com', "email:group:a@example.com", "email:a@b@example.com", "email:=?utf-8?q?a?=@example.com",
    "email:a@localhost", "email:a@example.com,b@example.com"])
def test_subject_alt_name_refuses(san):
    with pytest.raises(ValueError):
        validate_subject_alt_name(san)


def test_object_name():
    names = TypeAdapter(ObjectName)

    for name in ("employees", "R&D – Żółw 😀", "a" * 100):
        assert names.validate_python(f" {name} ") == name

    for name in ("", " ", "a" * 101, "a\tb", "a\nb", "a\x85b", "a\ufffdb"):
        with pytest.raises(ValueError):
            names.validate_python(name)


def test_email_address_alone():
    assert TypeAdapter(EmailStr).validate_python(" janusz@example.com ") == "janusz@example.com"

    with pytest.raises(ValueError):
        TypeAdapter(EmailStr).validate_python("janusz")


def test_phone_number():
    assert validate_phone_number("+48 (123) 456-789") == "+48123456789"

    for value in ("123456789", "+0123456789", "+48 123", "+48 123 456 78x", ""):
        with pytest.raises(ValueError):
            validate_phone_number(value)


def test_sans_survive_a_certificate():
    sans = ("dns:example.com", "ip:10.0.0.1", "ip:2001:db8::1", "email:a@example.com", "uri:https://example.com/x")
    assert unmap_sans(make_certificate(sans=sans)) == list(sans)
    assert unmap_sans(make_certificate()) == []


def test_canonical_san():
    assert canonical_san("ip:2001:DB8:0::1") == "ip:2001:db8::1"
    assert canonical_san("ip:nonsense") == "ip:nonsense"
    assert canonical_san("dns:Example.com") == "dns:Example.com"


def test_map_san_refuses_unknown_types():
    with pytest.raises(ValueError):
        map_san("rid:1.2.3")
