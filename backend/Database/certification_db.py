from pathlib import Path

from sqlalchemy import create_engine, String, select, or_
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session 

certification_db_path = f"sqlite:///{Path(__file__).with_name('certification_database.db')}"
sql_engine = create_engine(certification_db_path)

class Base(DeclarativeBase):
    pass

class Certificates(Base):
    __tablename__ = "certificates"

    student_id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id:  Mapped[str] = mapped_column(String(15), unique=True)
    issue_date: Mapped[str] = mapped_column(String(15))
    certificate_title: Mapped[str] = mapped_column(String(50))
    qr_path: Mapped[str] = mapped_column(String(100))
    status: Mapped[str] = mapped_column(String(15))

Base.metadata.create_all(sql_engine)

def get_certificate_dict(
    student_id: int | None = None,
    certificate_id: str | None = None
) -> dict | None:
    """Fetch a certificate row as a dict by student_id or certificate_id, else None."""
    if student_id is None and certificate_id is None:
        return None

    with Session(sql_engine) as session:
        stmt = select(Certificates).where(
            or_(
                Certificates.student_id == student_id,
                Certificates.certificate_id == certificate_id
            )
        )
        cert = session.scalar(stmt)

        if cert is None:
            return None

        return {
            column.name: getattr(cert, column.name)
            for column in Certificates.__table__.columns
        }

if __name__ == "__main__":
    print(get_certificate_dict(certificate_id="CERT202600005"))