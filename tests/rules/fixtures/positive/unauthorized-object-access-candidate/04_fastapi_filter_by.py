"""POSITIVE 4 — FastAPI APIRouter: keyword lookup by path parameter.

``filter_by(id=item_id)`` keyed ONLY by the client-controlled path
parameter — no identity keyword anywhere in the call.
"""
from fastapi import APIRouter

from models import Item

router = APIRouter()


@router.get("/items/{item_id}")
async def read_item(item_id: int):
    item = Item.query.filter_by(id=item_id).first()
    return {"name": item.name}
