"""What is asked of PostgreSQL, as far as that can be told without one."""
import pytest
from sqlalchemy.dialects import postgresql

from app.dbmodels.tinypki import InvitationStatus
from app.internal.exc import TinyPKIError, TinyPKIErrorReason
from app.internal.provisioner_store import decrypt_provisioner, encrypt_provisioner
from app.routers.api_invitations import ShownStatus, route_api_list_invitations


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


def test_filters_of_invitations():
    session = RecordingSession()
    route_api_list_invitations(before_id=None, subject=None, search=" 50%_ ", status=[ShownStatus.EXPIRED, ShownStatus.ISSUED],
                               blueprint=["guests"], session=session)
    assert "50/%%/_" in session.sql and "blueprint_name IN ('guests')" in session.sql
    assert "status IN ('CREATED', 'OPENED') AND tinyinvitation.expires_at <= " in session.sql
    assert "OR tinyinvitation.status = 'ISSUED'" in session.sql
    # every status in the database can be asked for
    assert {s.value for s in InvitationStatus} | {"EXPIRED"} == {s.value for s in ShownStatus}
