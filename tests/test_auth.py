from ksecproof.auth import password_hash, verify_password


def test_password_hash_round_trip_and_tamper_rejection() -> None:
    encoded = password_hash("correct", rounds=100_000)
    assert verify_password("correct", encoded)
    assert not verify_password("wrong", encoded)
    assert not verify_password("correct", encoded.replace("pbkdf2", "other"))
