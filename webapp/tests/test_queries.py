"""What is asked of PostgreSQL, as far as that can be told without one."""
import pytest
from sqlalchemy.dialects import postgresql

from app.dbmodels.tinypki import InvitationStatus
from app.internal.exc import TinyPKIError, TinyPKIErrorReason
from app.internal.provisioner_store import decrypt_provisioner, encrypt_provisioner
from app.internal.x509_list_query import common_list_x509_certificates, search_term, serial_numbers
from app.routers.api_invitations import ShownStatus, route_api_list_invitations


class RecordingSession:
    def exec(self, query):
        sql = str(query.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
        # the first one is the list, and others are what it can be filtered by
        self.sql = getattr(self, "sql", sql)
        return self

    def all(self) -> list:
        return []

    def one(self) -> int:
        return 0


def test_invitations_of_a_subject():
    session = RecordingSession()
    assert route_api_list_invitations(before_id=5, subject="email:a@b.c", session=session).invitations == []
    assert "subject_common_name = 'email:a@b.c' OR 'email:a@b.c' = ANY (tinyinvitation.subject_alt_names)" in session.sql
    assert "tinyinvitation.id < 5" in session.sql


def test_stored_provisioner():
    provisioner = {"name": "tinypki", "jwk": {"kid": "x"}}
    assert decrypt_provisioner(encrypt_provisioner(provisioner)[0]) == provisioner

    for token in ("garbage", "a.b.c.d.e", ""):
        with pytest.raises(TinyPKIError) as e:
            decrypt_provisioner(token)

        assert e.value.reason is TinyPKIErrorReason.PROVISIONER_UNREADABLE


def test_filters_of_invitations():
    session = RecordingSession()
    route_api_list_invitations(before_id=None, subject=None, search=" 50%_ ", status=[ShownStatus.EXPIRED, ShownStatus.ISSUED],
                               blueprint=["guests"], created_by=["olga"], session=session)
    assert "50/%%/_" in session.sql and "blueprint_name IN ('guests')" in session.sql
    assert "created_by IN ('olga')" in session.sql
    assert "status IN ('CREATED', 'OPENED') AND tinyinvitation.expires_at <= " in session.sql
    assert "OR tinyinvitation.status = 'ISSUED'" in session.sql
    assert all(f"{column} ILIKE" in session.sql or f"lower({column}) LIKE" in session.sql
               for column in ("account.username", "account.email"))
    # every status in the database can be asked for
    assert {s.value for s in InvitationStatus} | {"EXPIRED"} == {s.value for s in ShownStatus}


@pytest.mark.parametrize("search, condition", [
    ("#12", "tinyinvitation.id = 12"), ("12", "tinyinvitation.id = 12"), ("1234567890", None), ("#", None), ("12x", None),
    ("ff", "serial_no IN ('ff', '255')"), ("x", "serial_no IN ('x')"),
])
def test_ids_and_serial_numbers_of_invitations(search, condition):
    session = RecordingSession()
    route_api_list_invitations(before_id=None, subject=None, search=search, status=[], blueprint=[], session=session)
    assert condition in session.sql if condition else "tinyinvitation.id =" not in session.sql


def test_search_of_certificates():
    session = RecordingSession()
    common_list_x509_certificates(session, " Jan_50%' ", None, None)
    # literally, and as a value
    assert session.sql.count("Jan/_50/%%''") == 2 and session.sql.count("ESCAPE '/'") == 2


def test_unusual_searches():
    assert search_term(None) == search_term("  ") == ""
    assert serial_numbers("f" * 40) == ["f" * 40, str(16 ** 40 - 1)]
    # Python refuses to convert it
    assert serial_numbers("f" * 5000) == ["f" * 5000]

    with pytest.raises(TinyPKIError) as e:
        search_term("a\0")

    assert e.value.status_code == 422
