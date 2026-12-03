from math import ceil
from typing import Generic, List, Literal, TypeVar

from pydantic import BaseModel, Field

T = TypeVar("T")


class MessageResponse(BaseModel):
    message: str


class PaginationMeta(BaseModel):
    page: int
    page_size: int
    total_items: int
    total_pages: int


class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    meta: PaginationMeta

    @classmethod
    def build(cls, items: List[T], page: int, page_size: int, total_items: int) -> "PaginatedResponse[T]":
        total_pages = ceil(total_items / page_size) if total_items > 0 else 1
        return cls(
            items=items,
            meta=PaginationMeta(
                page=page,
                page_size=page_size,
                total_items=total_items,
                total_pages=total_pages,
            ),
        )


SortOrder = Literal["asc", "desc"]
