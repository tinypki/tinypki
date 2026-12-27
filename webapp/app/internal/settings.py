from typing import Optional

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlmodel import Session

from .util import utc_now
from ..dbmodels.tinypki import TinySetting
from ..dependencies import engine

SETTING_STEPCA_ROOT = "stepca_root"
SETTING_BOOTSTRAP = "bootstrap"
# {"webhook": internal/expiry_webhooks.py's ExpiryWebhook or None}
SETTING_CA_EXPIRY_WEBHOOK = "ca_expiry_webhook"


def get_setting(key: str) -> Optional[dict]:
    with Session(engine) as session:
        obj = session.get(TinySetting, key)
        return dict(obj.value) if obj else None


def set_setting(key: str, value: dict) -> None:
    now = utc_now()

    with Session(engine) as session:
        session.exec(
            pg_insert(TinySetting)
            .values(key=key, value=value, updated_at=now)
            .on_conflict_do_update(index_elements=["key"], set_={"value": value, "updated_at": now})
        )
        session.commit()


def set_setting_if_absent(key: str, value: dict) -> dict:
    """Store the value unless the key exists already; returns the value that ends up stored."""
    now = utc_now()

    with Session(engine) as session:
        session.exec(
            pg_insert(TinySetting)
            .values(key=key, value=value, updated_at=now)
            .on_conflict_do_nothing(index_elements=["key"])
        )
        session.commit()

    return get_setting(key) or value
