# pylint: disable=unused-argument,trailing-whitespace
"""
app.api.admin_guest_requests Docstring
"""
from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.auth.public import require_admin_dep
from app.core.db import get_db
from app.core.guest_requests import (
    GuestRequestApproveIn,
    GuestRequestUpdateIn,
    approve_guest_request,
    get_guest_request_detail,
    list_guest_requests,
    reject_guest_request,
    update_guest_request,
)

router = APIRouter(
    prefix="/api/admin/guest-requests",
    tags=["admin_guest_requests"],
    dependencies=[Depends(require_admin_dep)],
)


@router.get("")
async def api_guest_requests_list(
    request: Request,
    db: Session = Depends(get_db),
    email: str | None = None,
    status: str | None = None,
):
    return list_guest_requests(db=db, email=email, status=status)


@router.get("/{no}")
async def api_guest_request_detail(
    no: int,
    request: Request,
    db: Session = Depends(get_db),
):
    return get_guest_request_detail(db=db, no=no)


@router.put("/{no}")
async def api_guest_request_update(
    no: int,
    payload: GuestRequestUpdateIn,
    request: Request,
    db: Session = Depends(get_db),
    admin_user = Depends(require_admin_dep),
):
    return update_guest_request(db=db, no=no, payload=payload, admin_user=admin_user)


@router.post("/{no}/approve")
async def api_guest_request_approve(
    no: int,
    request: Request,
    payload: GuestRequestApproveIn | None = None,
    db: Session = Depends(get_db),
    admin_user = Depends(require_admin_dep),    
):
    approve_url = payload.approve_url if payload else None
    return await approve_guest_request(db=db, no=no, approve_url=approve_url, admin_user=admin_user)


@router.post("/{no}/reject")
async def api_guest_request_reject(
    no: int,
    request: Request,
    db: Session = Depends(get_db),
    admin_user = Depends(require_admin_dep),
):
    return reject_guest_request(db=db, no=no, admin_user=admin_user)
