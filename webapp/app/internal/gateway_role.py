"""
What gateway-dmz may do in the database. It decides who can use the services behind the gateway, and connects to the database with a
role of its own: it reads only the columns listed here, no secret among them, and can add audit events. It can't read them, or
change anything.

These permissions are set on every start of the webapp, after the migrations: a table that a migration has created anew has them too,
and what isn't in the list any more is taken away. The role itself has to exist already: see compose.yml and docs/attach.md.
"""
from sqlalchemy import Engine, text

ROLE = "tinypki_gateway"

# exactly the columns that the queries in gateway-dmz/store.go name
READS = {
    "alembic_version": ("version_num",),
    "indexfreshness": ("fresh_until",),
    "certificate": ("serial_no", "fingerprint_sha256", "provisioner_name"),
    "revocation": ("serial_no",),
    "tinyinvitation": ("serial_no", "blueprint_name", "account_id"),
    "account": ("id", "issuer", "provider_name"),
    "identityprovider": ("name", "kind", "issuer", "authorization_url"),
    "tinyjwkprovisioner": ("name", "allows_sign_in"),
    "service": ("name", "hostname", "enabled", "send_identity", "collaborators", "groups", "provisioners"),
    "accessgroup": ("name", "rules"),
}
ADDS = {"auditevent": ("time", "event", "by", "client", "details")}


def statements() -> list[str]:
    def columns(names: tuple[str, ...]) -> str:
        return ", ".join(f'"{name}"' for name in names)

    return [
        # also from single columns
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {ROLE}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {ROLE}",
        *(f"GRANT SELECT ({columns(names)}) ON {table} TO {ROLE}" for table, names in READS.items()),
        *(f"GRANT INSERT ({columns(names)}) ON {table} TO {ROLE}" for table, names in ADDS.items()),
        # for the numbers of the events
        f"GRANT USAGE ON SEQUENCE auditevent_id_seq TO {ROLE}",
    ]


def role_exists(engine: Engine) -> bool:
    with engine.connect() as connection:
        return connection.execute(text("SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = :role"), {"role": ROLE}).scalar_one() == 1


def grant_gateway(engine: Engine) -> bool:
    """Whether there is such a role."""
    if not role_exists(engine):
        return False

    # all at once: gateway-dmz never sees the time in between
    with engine.begin() as connection:
        for statement in statements():
            connection.execute(text(statement))

    return True
