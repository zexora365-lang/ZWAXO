
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import (
    Base,
    User,
    UserExternalIdentity,
)


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(
        dbapi_connection,
        connection_record,
    ):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)

    test_session_factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    with test_session_factory() as session:
        yield session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_user(
    db_session: Session,
    *,
    username: str,
    email: str,
) -> User:
    user = User(
        username=username,
        email=email,
    )

    db_session.add(user)
    db_session.flush()

    return user


def create_google_identity(
    user: User,
    *,
    subject: str,
    email: str | None = None,
    email_verified: bool = False,
) -> UserExternalIdentity:
    return UserExternalIdentity(
        user=user,
        provider="google",
        issuer="https://accounts.google.com",
        subject=subject,
        email=email,
        email_verified=email_verified,
    )


def test_external_identity_can_be_created_for_user(
    db_session: Session,
) -> None:
    user = create_user(
        db_session,
        username="google_user",
        email="google@example.com",
    )

    identity = create_google_identity(
        user,
        subject="google-subject-001",
        email="google@example.com",
        email_verified=True,
    )

    db_session.add(identity)
    db_session.commit()

    stored_identity = db_session.scalar(
        select(UserExternalIdentity).where(
            UserExternalIdentity.subject == "google-subject-001"
        )
    )

    assert stored_identity is not None
    assert stored_identity.user_id == user.id
    assert stored_identity.provider == "google"
    assert stored_identity.issuer == "https://accounts.google.com"
    assert stored_identity.email_verified is True


def test_same_external_identity_cannot_belong_to_two_users(
    db_session: Session,
) -> None:
    first_user = create_user(
        db_session,
        username="first_user",
        email="first@example.com",
    )

    second_user = create_user(
        db_session,
        username="second_user",
        email="second@example.com",
    )

    db_session.add(
        create_google_identity(
            first_user,
            subject="shared-google-subject",
        )
    )
    db_session.commit()

    db_session.add(
        create_google_identity(
            second_user,
            subject="shared-google-subject",
        )
    )

    with pytest.raises(IntegrityError):
        db_session.commit()

    db_session.rollback()

    identities = db_session.scalars(
        select(UserExternalIdentity)
    ).all()

    assert len(identities) == 1
    assert identities[0].user_id == first_user.id


def test_different_google_subjects_can_belong_to_same_user(
    db_session: Session,
) -> None:
    user = create_user(
        db_session,
        username="linked_user",
        email="linked@example.com",
    )

    first_identity = create_google_identity(
        user,
        subject="google-subject-001",
    )

    second_identity = UserExternalIdentity(
        user=user,
        provider="google",
        issuer="https://accounts.google.com",
        subject="google-subject-002",
    )

    db_session.add_all([first_identity, second_identity])
    db_session.commit()

    identities = db_session.scalars(
        select(UserExternalIdentity).where(
            UserExternalIdentity.user_id == user.id
        )
    ).all()

    assert len(identities) == 2


def test_identity_key_includes_provider_and_issuer(
    db_session: Session,
) -> None:
    user = create_user(
        db_session,
        username="provider_user",
        email="provider@example.com",
    )

    google_identity = create_google_identity(
        user,
        subject="same-subject",
    )

    other_provider_identity = UserExternalIdentity(
        user=user,
        provider="another-provider",
        issuer="https://identity.example.com",
        subject="same-subject",
    )

    db_session.add_all([google_identity, other_provider_identity])
    db_session.commit()

    identities = db_session.scalars(
        select(UserExternalIdentity).where(
            UserExternalIdentity.subject == "same-subject"
        )
    ).all()

    assert len(identities) == 2


def test_google_identity_can_exist_without_email(
    db_session: Session,
) -> None:
    user = create_user(
        db_session,
        username="no_email_user",
        email="no-email@example.com",
    )

    identity = create_google_identity(
        user,
        subject="google-no-email",
    )

    db_session.add(identity)
    db_session.commit()

    stored_identity = db_session.scalar(
        select(UserExternalIdentity).where(
            UserExternalIdentity.subject == "google-no-email"
        )
    )

    assert stored_identity is not None
    assert stored_identity.email is None
    assert stored_identity.email_verified is False


def test_external_identity_is_deleted_with_user(
    db_session: Session,
) -> None:
    user = create_user(
        db_session,
        username="delete_user",
        email="delete@example.com",
    )

    identity = create_google_identity(
        user,
        subject="google-delete-subject",
    )

    db_session.add(identity)
    db_session.commit()

    db_session.delete(user)
    db_session.commit()

    remaining_identity = db_session.scalar(
        select(UserExternalIdentity).where(
            UserExternalIdentity.subject == "google-delete-subject"
        )
    )

    assert remaining_identity is None
