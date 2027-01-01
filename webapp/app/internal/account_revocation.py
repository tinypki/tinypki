"""Revoking the certificates that accounts of identity providers have obtained."""
import asyncio
from collections.abc import Callable

import httpx
from sqlmodel import Session, select

from .admins import is_panel_certificate, under_way
from .util import utc_now
from .exc import NoDefaultProvisioner, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from .self_service import account_certificates, cancel_pending
from .x509_revoke import common_revoke
from ..dbmodels.index import Certificate
from ..dbmodels.tinypki import Account, TinyInvitation
from ..middleware import app_logger
from ..stepapi.revoke import CertAlreadyRevokedError, RevocationReason

# what revoke_account_certificates() can answer, for the API's documentation
REVOCATION_ERRORS = (
    (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
    (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
    (502, TinyPKIErrorReason.REVOKE_GENERIC_ERR),
)


def _valid_certificates(session: Session, account_ids: list[int]) -> list[Certificate]:
    return [c for certs in account_certificates(session, account_ids, utc_now()).values() for c in certs]


def split_by_panel_access(session: Session, account_ids: list[int]) -> tuple[list[str], list[str]]:
    """Serial numbers of the accounts' valid certificates: ordinary ones, and ones with the name of a panel user."""
    ordinary: list[str] = []
    panel: list[str] = []

    for cert in _valid_certificates(session, account_ids):
        (panel if is_panel_certificate(session, cert) else ordinary).append(cert.serial_no)

    return ordinary, panel


async def wait_until_issued(session: Session, concerns: Callable[[TinyInvitation], bool]) -> None:
    """
    Before certificates are looked up to be revoked: until the ones that are being issued at this moment are in the index, where they
    can be found. New ones have to be made impossible before.
    """
    for _ in range(20):
        if not any(concerns(i) for i in session.exec(select(TinyInvitation).where(under_way(utc_now()))).all()):
            return

        session.rollback()
        await asyncio.sleep(0.5)

    app_logger.warning("A certificate is still being issued, or isn't in the index, and may have to be revoked later")


async def revoke_account_certificates(session: Session, account_ids: list[int], *,
                                      except_panel_users: bool = False) -> list[str]:
    """
    Returns the serial numbers. New certificates have to be made impossible before. Stops at the first error; may be
    repeated then.
    """
    await wait_until_issued(session, lambda i: i.account_id in account_ids)
    ordinary, panel = split_by_panel_access(session, account_ids)
    serials = ordinary if except_panel_users else ordinary + panel
    await revoke_all(session, serials, RevocationReason.affiliationChanged)
    return serials


async def revoke_all(session: Session, serials: list[str], reason: RevocationReason) -> None:
    """Stops at the first error; may be repeated then."""
    for serial_no in serials:
        try:
            await common_revoke(session, serial_no, reason)
        except CertAlreadyRevokedError:
            pass
        except NoDefaultProvisioner:
            raise TinyPKIError(404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER)
        except RevokeReqStalledError:
            raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_REQ_STALLED)
        except TinyPKIError:
            raise
        except (RuntimeError, httpx.HTTPError) as e:
            app_logger.exception("Unable to revoke a certificate", serial_no=serial_no, exc_info=e)
            raise TinyPKIError(502, TinyPKIErrorReason.REVOKE_GENERIC_ERR)


def check_may_block(session: Session, account_id: int, *, operator: bool) -> None:
    """Blocking an account revokes its certificates, and operators can't revoke the ones of panel users."""
    if operator and split_by_panel_access(session, [account_id])[1]:
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)


async def prevent_new_certificates(session: Session, account: Account) -> None:
    """Blocks the account. The certificates it has stay valid until they are revoked, which has to come after this."""
    account_id = account.id

    def block() -> None:
        account.blocked = True
        session.add(account)
        session.commit()
        cancel_pending(session, account_id)

    # in a thread, because it waits while a request to the portal has the account locked
    await asyncio.to_thread(block)
