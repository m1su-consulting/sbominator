from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from sbominator.config import get_settings
from sbominator.deps import DB, api_client
from sbominator.models import ApiKey, User
from sbominator.services.evaluate import check, normalise_project_path, submit
from sbominator.services.sbom import SbomError, parse_sbom

router = APIRouter(prefix="/api/v1", tags=["api"])
Client = Annotated[ApiKey | User, Depends(api_client)]


async def _read_sbom(request: Request) -> bytes:
    limit = get_settings().max_sbom_bytes
    ctype = request.headers.get("content-type", "")
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("file") or form.get("sbom")
        if upload is None or isinstance(upload, str):
            raise HTTPException(400, "Multipart upload needs a 'file' field")
        raw = await upload.read(limit + 1)
    else:
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > limit:
                break
    if len(raw) > limit:
        raise HTTPException(413, f"SBOM larger than {limit} bytes")
    return raw


def _parse(raw: bytes):
    try:
        return parse_sbom(raw)
    except (SbomError, UnicodeDecodeError) as e:
        raise HTTPException(422, str(e)) from e


@router.post("/check", summary="Evaluate an SBOM without storing anything")
async def check_sbom(request: Request, session: DB, client: Client):
    parsed = _parse(await _read_sbom(request))
    return check(session, parsed).to_dict()


@router.post("/sbom", summary="Evaluate an SBOM for a project and register its dependencies")
async def submit_sbom(
    request: Request,
    session: DB,
    client: Client,
    project: Annotated[str, Query(description="Project path, e.g. acme/payments/api", max_length=500)],
):
    try:
        path = normalise_project_path(project)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    parsed = _parse(await _read_sbom(request))
    key_id = client.id if isinstance(client, ApiKey) else None
    return submit(session, parsed, path, api_key_id=key_id).to_dict()
