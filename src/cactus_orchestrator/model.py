from datetime import datetime
from enum import IntEnum, auto

from sqlalchemy import (
    BOOLEAN,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    desc,
    false,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


UserUniqueConstraintName = "subject_id_issuer_id_key"


class User(Base):
    """Store for users and their global configuration options"""

    __tablename__ = "user_"
    __table_args__ = (
        UniqueConstraint(
            "subject_id",
            "issuer_id",
            name=UserUniqueConstraintName,
        ),
    )

    user_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    subject_id: Mapped[str] = mapped_column(String, nullable=False)  # JWT sub
    issuer_id: Mapped[str] = mapped_column(String, nullable=False)  # JWT iss
    user_name: Mapped[str] = mapped_column(String, nullable=True)

    subscription_domain: Mapped[str | None] = mapped_column(
        String, nullable=True
    )  # What FQDN is allowed to be subscribed
    pen: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0
    )  # 0 is the only reserved PEN so can be used as the NULL value.

    run_groups: Mapped[list["RunGroup"]] = relationship(
        lazy="raise", back_populates="user", foreign_keys="RunGroup.user_id"
    )
    certificates: Mapped[list["Certificate"]] = relationship(lazy="raise")


class Certificate(Base):
    """A TLS client certificate (device or aggregator) owned by a User. A single Certificate can be assigned to many
    RunGroups (owned by the same User) to allow a client to reuse the same certificate across multiple groups.

    Only the public certificate is stored - the private key is only ever returned to the user at generation time."""

    __tablename__ = "certificate"
    __table_args__ = (
        UniqueConstraint("id", "user_id", name="certificate_id_user_id_key"),  # Target for RunGroup's composite FK
        Index("certificate_user_id_idx", "user_id", "id"),
    )

    certificate_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("user_.id"), nullable=False)  # User who owns this certificate

    name: Mapped[str] = mapped_column(String, nullable=False)  # descriptive name
    is_device_cert: Mapped[bool] = mapped_column(
        BOOLEAN, nullable=False
    )  # If True - certificate_pem represents a device certificate. Otherwise it's an aggregator certificate
    certificate_pem: Mapped[bytes] = mapped_column(
        LargeBinary, nullable=False, deferred=True
    )  # PEM encoded EE certificate (no chain)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )  # When certificate_pem was most recently (re)generated
    generation: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0"
    )  # Monotonic regeneration counter; regeneration locks the row (SELECT FOR UPDATE) to serialise increments

    run_groups: Mapped[list["RunGroup"]] = relationship(
        lazy="raise",
        back_populates="certificate",
        primaryjoin="Certificate.certificate_id == RunGroup.certificate_id",
        foreign_keys="RunGroup.certificate_id",
    )


class RunGroup(Base):
    """A RunGroup is so users can organise their runs under the label of a specific device/client. References the
    (optional) Certificate that will be utilised by runs under this group. Contains some settings that are unique to all
    runs in this group."""

    __tablename__ = "run_group"
    __table_args__ = (
        Index(
            "run_group_user_id_idx",
            "user_id",
            "id",
        ),
        Index("run_group_certificate_id_idx", "certificate_id"),
        # Composite FK ensures a RunGroup can only ever reference a Certificate owned by the same User.
        # (MATCH SIMPLE semantics - a NULL certificate_id is not checked)
        ForeignKeyConstraint(
            ["certificate_id", "user_id"],
            ["certificate.id", "certificate.user_id"],
            name="run_group_certificate_id_user_id_fkey",
        ),
    )

    run_group_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)  # primary key
    user_id: Mapped[int] = mapped_column(ForeignKey("user_.id"))  # User who owns this group

    name: Mapped[str] = mapped_column(String, nullable=False)  # descriptive name
    csip_aus_version: Mapped[str] = mapped_column(
        String, nullable=False
    )  # What test cases are used in this group - should be treated as immutable
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    certificate_id: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )  # The assigned Certificate (if any). None means no certificate - runs cannot be started

    is_static_uri: Mapped[bool] = mapped_column(
        BOOLEAN
    )  # If True - always use the same URI for all spawned instances (this will limit users to a single run at a time)

    runs: Mapped[list["Run"]] = relationship(lazy="raise", back_populates="run_group")
    user: Mapped["User"] = relationship(lazy="raise", foreign_keys=[user_id])
    certificate: Mapped["Certificate | None"] = relationship(
        lazy="raise",
        back_populates="run_groups",
        primaryjoin="RunGroup.certificate_id == Certificate.certificate_id",
        foreign_keys=[certificate_id],
    )


SANDBOX_TEST_PROCEDURE_ID = "SANDBOX"  # Run.testprocedure_id for all sandbox runs (see Run.is_sandbox)


class RunStatus(IntEnum):
    initialised = auto()
    started = auto()
    finalised_by_client = auto()  # Run has been terminated by client finalisation
    finalised_by_timeout = auto()  # Run has been terminated by timeout finalisation
    terminated = auto()  # Run was never explicitly finalised, shutdown somehow.
    provisioning = auto()  # Run has just been created - k8s services will be started next.
    skipped = auto()  # Run was skipped (e.g., playlist started from a later index)


class Run(Base):
    __tablename__ = "run"
    __table_args__ = (
        Index(
            "run_status_created_at_testprocedure_id_idx",
            "run_status",
            "created_at",
            "testprocedure_id",
        ),
        Index(
            "run_group_id_run_status_idx",
            "run_group_id",
            "run_status",
        ),
        Index(
            "run_group_id_testprocedure_id_run_id_idx",
            "run_group_id",
            "testprocedure_id",
            desc("id"),
        ),
        Index("run_certificate_id_idx", "certificate_id"),
    )

    run_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    run_group_id: Mapped[int] = mapped_column(ForeignKey("run_group.id"))
    pod_name: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )  # This is the pod name that is servicing this run - it won't be unique due to playlists runs sharing a pod.
    # Only set once the podman resources have been created

    testprocedure_id: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    finalised_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=None)
    run_status: Mapped[RunStatus] = mapped_column(Integer, nullable=False)

    all_criteria_met: Mapped[bool | None] = mapped_column(
        BOOLEAN, nullable=True
    )  # True if EVERY criteria was met at run finalisation. False if there were issues. None if no data/still running
    warnings: Mapped[list[dict] | None] = mapped_column(
        JSONB, nullable=True
    )  # list[WarningEntry], as reported by the runner. None if no data/still running, [] if
    # finalised with no warnings raised.
    is_device_cert: Mapped[bool] = mapped_column(
        BOOLEAN, server_default="0"
    )  # If True - this run was initialised using device certificate. Otherwise initialised using aggregator certificate
    certificate_id: Mapped[int | None] = mapped_column(
        ForeignKey("certificate.id", ondelete="SET NULL"), nullable=True
    )  # The Certificate this run uses - copied from the RunGroup at creation so that later changes to the RunGroup's
    # certificate assignment don't affect in progress runs/playlists. None if the certificate has since been deleted

    # Playlist support - nullable for single-run executions
    playlist_execution_id: Mapped[str | None] = mapped_column(
        String, nullable=True, index=True
    )  # UUID linking runs in the same playlist execution
    playlist_order: Mapped[int | None] = mapped_column(Integer, nullable=True)  # 0-based order within the playlist

    is_sandbox: Mapped[bool] = mapped_column(
        BOOLEAN, nullable=False, default=False, server_default=false()
    )  # If True - this is a "sandbox" run (testprocedure_id = SANDBOX_TEST_PROCEDURE_ID) using a user supplied test
    # definition. Sandbox runs are NOT valid for use in compliance.

    run_group: Mapped["RunGroup"] = relationship(lazy="raise")


class ComplianceRequestFinalisation(Base):
    """Records each time a compliance request was finalised.

    Records,
    - the parent compliance request
    - who finalisation the compliance and when
    - the PDF compliance report (as file_data)
    """

    __tablename__ = "compliance_request_finalisation"

    compliance_request_finalisation_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    compliance_request_id: Mapped[int] = mapped_column(ForeignKey("compliance_request.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_by: Mapped[int] = mapped_column(ForeignKey("user_.id"))


class ComplianceRequestStatus(IntEnum):
    """Encodes the status of a compliance request

    submitted    - client has created the request
                   admin has ability to open the request (see under_review)
                   client has ability to edit request
    under_review - once an admin opens a previously submitted request its status changes to 'under review'
                   admin has ability to edit the request
                   client can no longer edit the request
    pushed_back  - admin has pushed the request back to the client (changes needed)
                   admin can no longer edit the request
                   client has ability to edit the request
    finalised    - the compliance request is finalised (a compliance finalisation record gets created)
                   neither admin nor client can modify the request
    reopened     - the compliance request was reopened by the admin for editing after a previous finalisation
    """

    SUBMITTED = auto()
    UNDER_REVIEW = auto()
    PUSHED_BACK = auto()
    FINALISED = auto()
    REOPENED = auto()


class ComplianceRequest(Base):
    """Records each instance a compliance request made by a client

    Each compliance request records
    - A set of compliance classes to be assessed under.
    - A set of successful runs the cover the above compliance classes.
    - A collection of table metadata (e.g. created_at etc.)
    - A collection of compliance request metadata (e.g.
    """

    __tablename__ = "compliance_request"

    compliance_request_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)

    # Table metadata
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_by: Mapped[int] = mapped_column(ForeignKey("user_.id"))  # the client(user) who requested compliance
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_by: Mapped[int] = mapped_column(
        ForeignKey("user_.id")
    )  # the last user to update the compliance request - could be the client or an admin
    created_by_user: Mapped[User] = relationship(foreign_keys=created_by, lazy="raise")
    updated_by_user: Mapped[User] = relationship(foreign_keys=updated_by, lazy="raise")

    # Status
    status: Mapped[ComplianceRequestStatus] = mapped_column(Integer, nullable=False)

    # Compliance classes
    classes: Mapped[set["ComplianceRequestClass"]] = relationship(lazy="raise", cascade="all, delete-orphan")
    runs: Mapped[set["ComplianceRequestRun"]] = relationship(lazy="raise", cascade="all, delete-orphan")

    # Compliance request metadata
    csip_aus_version: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    cactus_version: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    witnessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    der_brand: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    der_oem: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    der_series: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    der_cec_listed_models: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    der_unlisted_models: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    der_white_labelled_models: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    software_client_type: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    software_client_name: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    software_client_versions: Mapped[str] = mapped_column(String, nullable=False, unique=False)
    onsite_hardware_details: Mapped[str] = mapped_column(String, nullable=False, unique=False)


class ComplianceRequestClass(Base):
    """Many-to-one mapping from compliance_request to a set of compliance classes ("A", "DER-A" etc)"""

    __tablename__ = "compliance_request_class"

    compliance_request_class_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)

    compliance_request_id: Mapped[int] = mapped_column(ForeignKey("compliance_request.id"))
    compliance_class: Mapped[str] = mapped_column(String, nullable=False, unique=False)


class ComplianceRequestRun(Base):
    """Many-to-one mapping from compliance request to a set of runs"""

    __tablename__ = "compliance_request_run"

    compliance_request_run_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)

    compliance_request_id: Mapped[int] = mapped_column(ForeignKey("compliance_request.id"))
    compliance_run_id: Mapped[int] = mapped_column(ForeignKey("run.id"))
    compliance_run: Mapped[Run] = relationship(lazy="selectin")


class DeployRelease(Base):
    """Records each time update.sh deploys a cactus-deploy release. Append only - a rollback appends a new record
    with the older tag, so ordering is by created_at, not by release_tag."""

    __tablename__ = "deploy_release"

    deploy_release_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    release_tag: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)


AUDIT_SYSTEM_USER_ID = -1  # AuditLog.user_id for changes made by automated processes (eg background tasks)


class AuditChangeType(IntEnum):
    """Roughly categorises an AuditLog entry. Implicitly defines what AuditLog.record_ids is referencing.

    Values are persisted - don't change/reuse existing values."""

    # record_ids is User.user_id
    USER_CREATED = 100
    USER_UPDATED = 101

    # record_ids is RunGroup.run_group_id
    RUN_GROUP_CREATED = 200
    RUN_GROUP_UPDATED = 201
    RUN_GROUP_DELETED = 202
    RUN_GROUP_CERTIFICATE_GENERATED = 203  # Legacy (pre Certificate model) - no longer generated
    RUN_GROUP_CERTIFICATE_ASSIGNED = 204  # The assigned certificate changed (description has details)

    # record_ids is Run.run_id
    RUN_CREATED = 300
    RUN_UPDATED = 301
    RUN_DELETED = 302
    RUN_STARTED = 303
    RUN_FINALISED = 304
    RUN_REPORT_REGENERATED = 305  # The PDF report (stored in the file store) was regenerated

    # record_ids is Certificate.certificate_id
    CERTIFICATE_CREATED = 500
    CERTIFICATE_REGENERATED = 501
    CERTIFICATE_DELETED = 502

    # record_ids is ComplianceRequest.compliance_request_id
    COMPLIANCE_REQUEST_CREATED = 400
    COMPLIANCE_REQUEST_UPDATED = 401
    COMPLIANCE_REQUEST_DELETED = 402
    COMPLIANCE_REQUEST_FINALISED = 403


class AuditLog(Base):
    """Append only record of the (committed) write operations made to the DB. Use cactus_orchestrator.audit.audit_log
    to create these.

    Deliberately has NO foreign keys - entries must outlive the records that they reference."""

    __tablename__ = "audit_log"

    audit_log_id: Mapped[int] = mapped_column(name="id", primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    user_id: Mapped[int] = mapped_column(
        Integer, nullable=False
    )  # The user that triggered the change (NOT necessarily the owner of the records) or AUDIT_SYSTEM_USER_ID
    change_type: Mapped[AuditChangeType] = mapped_column(Integer, nullable=False)
    record_ids: Mapped[list[int]] = mapped_column(
        ARRAY(Integer), nullable=False
    )  # What records were affected - change_type identifies the type of record
    description: Mapped[str] = mapped_column(String, nullable=False)
