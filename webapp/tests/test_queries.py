"""What is asked of PostgreSQL, as far as that can be told without one."""
import pytest
from sqlalchemy.dialects import postgresql

from app.internal.exc import TinyPKIError, TinyPKIErrorReason
from app.internal.provisioner_store import decrypt_provisioner, encrypt_provisioner
from app.routers.api_invitations import route_api_list_invitations


class RecordingSession:
    def exec(self, query):
        self.sql = str(query.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
        return self

    def all(self) -> list:
        return []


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
