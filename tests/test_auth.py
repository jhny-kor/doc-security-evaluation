from ksecproof.auth import needs_rehash, password_hash, verify_password
from ksecproof.service import KSecProofService


def test_password_hash_round_trip_and_tamper_rejection() -> None:
    encoded = password_hash("correct")
    assert encoded.startswith("$argon2id$")
    assert verify_password("correct", encoded)
    assert not verify_password("wrong", encoded)
    assert not verify_password("correct", encoded.replace("argon2id", "other"))
    assert not needs_rehash(encoded)


def test_legacy_pbkdf2_records_verify_and_require_migration() -> None:
    encoded = password_hash("correct", rounds=100_000)
    assert verify_password("correct", encoded)
    assert needs_rehash(encoded)


def test_local_login_rehashes_a_legacy_record() -> None:
    service = KSecProofService()
    account = service.create_user(
        "bootstrap",
        role="admin",
        user_id="legacy-user",
        password="correct",
        roles=["operator"],
    )
    account.password_hash = password_hash("correct", rounds=100_000)
    service.authenticate_user("legacy-user", "operator", "correct")
    assert account.password_hash.startswith("$argon2id$")
