from typing import Any, Dict, Tuple, Type

from sqlalchemy import asc, desc, func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select


def apply_sorting(
    stmt: Select[Any],
    model: Type[Any],
    sort_by: str,
    sort_order: str,
    allowed_fields: Dict[str, Any],
    default_field: str,
) -> Select[Any]:
    """Apply safe column-whitelisted sorting to a SQLAlchemy Select statement."""
    column = allowed_fields.get(sort_by) or allowed_fields[default_field]
    order_fn = asc if sort_order.lower() == "asc" else desc
    return stmt.order_by(order_fn(column))


def paginate_select(
    db: Session,
    stmt: Select[Any],
    page: int,
    page_size: int,
) -> Tuple[list[Any], int]:
    """Execute a paginated SQLAlchemy query and return (items, total_count)."""
    count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
    total_items = db.execute(count_stmt).scalar_one()
    offset = (page - 1) * page_size
    items = list(db.execute(stmt.offset(offset).limit(page_size)).scalars().all())
    return items, int(total_items)
