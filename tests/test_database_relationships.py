
from datetime import UTC, datetime

from sqlalchemy.orm import configure_mappers
from zwaxo.database.models import (
    User,
    UserCredential,
    UserPrivacy,
    UserProfile,
    UserSession,
)


def test_all_orm_relationships_configure() -> None:
    configure_mappers()

    assert set(User.__mapper__.relationships.keys()) == {
        "credential",
        "sessions",
        "profile",
        "privacy",
    }


def test_user_relationship_cardinality() -> None:
    assert User.credential.property.uselist is False
    assert User.sessions.property.uselist is True
    assert User.profile.property.uselist is False
    assert User.privacy.property.uselist is False


def test_child_models_reference_user_relationship() -> None:
    assert UserCredential.user.property.mapper.class_ is User
    assert UserSession.user.property.mapper.class_ is User
    assert UserProfile.user.property.mapper.class_ is User
    assert UserPrivacy.user.property.mapper.class_ is User


def test_relationships_have_delete_orphan_cascade() -> None:
    for relationship_name in (
        "credential",
        "sessions",
        "profile",
        "privacy",
    ):
        relationship = User.__mapper__.relationships[relationship_name]

        assert "delete-orphan" in relationship.cascade
        assert relationship.passive_deletes is True


def test_user_relationships_work_in_both_directions() -> None:
    user = User(
        username="relationship_test",
        email="relationship@example.com",
    )

    credential = UserCredential(password_hash="test-hash")
    profile = UserProfile(display_name="Relationship Test")
    privacy = UserPrivacy()
    session = UserSession(
        token_hash="test-token-hash",
        expires_at=datetime(2030, 1, 1, tzinfo=UTC),
    )

    user.credential = credential
    user.profile = profile
    user.privacy = privacy
    user.sessions.append(session)

    assert credential.user is user
    assert profile.user is user
    assert privacy.user is user
    assert session.user is user

    assert user.credential is credential
    assert user.profile is profile
    assert user.privacy is privacy
    assert session in user.sessions
