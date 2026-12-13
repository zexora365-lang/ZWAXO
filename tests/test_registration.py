
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from zwaxo.database.models import (
    Base,
    User,
    UserCredential,
    UserPrivacy,
    UserProfile,
)
from zwaxo.identity.passwords import verify_password
from zwaxo.identity.registration import (
    RegistrationConflictError,
    register_user,
)
from zwaxo.identity.schemas import RegistrationRequest


@pytest.fixture
def db_session():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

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


def make_registration(
    username: str = "test_user",
    email: str = "test@example.com",
) -> RegistrationRequest:
    return RegistrationRequest(
        username=username,
        email=email,
        password="Strong-Password-123!",
        display_name="Test User",
    )


def test_register_user_creates_account_and_related_records(
    db_session: Session,
) -> None:
    registration = make_registration()

    user = register_user(db_session, registration)

    assert user.id is not None
    assert user.username == "test_user"
    assert user.email == "test@example.com"
    assert user.is_active is True

    assert user.profile is not None
    assert user.profile.display_name == "Test User"

    assert user.privacy is not None
    assert user.privacy.profile_visibility == "public"

    assert user.credential is not None
    assert user.credential.password_hash != registration.password
    assert user.credential.password_hash.startswith("$argon2id$")


def test_register_user_stores_verifiable_password_hash(
    db_session: Session,
) -> None:
    registration = make_registration()

    user = register_user(db_session, registration)

    assert user.credential is not None
    assert verify_password(
        registration.password,
        user.credential.password_hash,
    )


def test_duplicate_username_is_rejected(
    db_session: Session,
) -> None:
    register_user(
        db_session,
        make_registration(),
    )

    with pytest.raises(RegistrationConflictError):
        register_user(
            db_session,
            make_registration(email="another@example.com"),
        )

    users = db_session.scalars(select(User)).all()
    assert len(users) == 1


def test_duplicate_email_is_rejected(
    db_session: Session,
) -> None:
    register_user(
        db_session,
        make_registration(),
    )

    with pytest.raises(RegistrationConflictError):
        register_user(
            db_session,
            make_registration(username="another_user"),
        )

    users = db_session.scalars(select(User)).all()
    assert len(users) == 1


def test_registration_creates_exactly_one_related_record_each(
    db_session: Session,
) -> None:
    register_user(
        db_session,
        make_registration(),
    )

    assert len(db_session.scalars(select(User)).all()) == 1
    assert len(db_session.scalars(select(UserCredential)).all()) == 1
    assert len(db_session.scalars(select(UserProfile)).all()) == 1
    assert len(db_session.scalars(select(UserPrivacy)).all()) == 1
