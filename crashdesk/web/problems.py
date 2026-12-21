"""Crash problems of an app: the list, one problem with its reports, downloads and deleting."""

import io
import json
import zipfile
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from crashdesk.models import App, CrashReport, Problem
from crashdesk.web.apps import membership
from crashdesk.web.core import Db, FullSession, audit, check_csrf, redirect, render

PAGE = 50
SORTS = {"count": Problem.count.desc(), "last": Problem.last_seen.desc(), "first": Problem.first_seen.desc()}

router = APIRouter()
Csrf = Depends(check_csrf)


def report_json(report: CrashReport) -> dict:
    """The report as the app sent it, plus when it arrived."""
    return {
        "format": 1,
        "id": str(report.report_id),
        "version": report.version,
        "system": report.system,
        "seconds": report.seconds,
        "reason": report.reason,
        "message": report.message,
        "stack": report.stack,
        "received": report.received_at.isoformat(),
    }


def problem_json(problem: Problem) -> dict:
    return {
        "id": problem.id,
        "version": problem.version,
        "reason": problem.reason,
        "message": problem.message,
        "top_frame": problem.top_frame,
        "count": problem.count,
        "first_seen": problem.first_seen.isoformat(),
        "last_seen": problem.last_seen.isoformat(),
    }


def list_problems(db: Session, app: App, version: str, sort: str, page: int) -> tuple[list[Problem], int]:
    query = select(Problem).where(Problem.app_id == app.id)
    if version:
        query = query.where(Problem.version == version)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(SORTS.get(sort, SORTS["count"]), Problem.id).limit(PAGE).offset(page * PAGE))
    return list(rows), total


def versions(db: Session, app: App) -> list[tuple[str, int]]:
    """Versions with crashes, newest first (compared as numbers: 0.10.0 is newer than 0.9.0)."""
    rows = db.execute(
        select(Problem.version, func.sum(Problem.count)).where(Problem.app_id == app.id).group_by(Problem.version)
    ).all()
    return sorted(((version, int(total)) for version, total in rows), reverse=True,
                  key=lambda row: tuple(int(part) for part in row[0].split(".")))  # fmt: skip


def find_problem(db: Session, app: App, problem_id: int) -> Problem:
    problem = db.get(Problem, problem_id)
    if problem is None or problem.app_id != app.id:
        raise HTTPException(404)
    return problem


def problem_reports(db: Session, problem: Problem) -> list[CrashReport]:
    return list(
        db.scalars(
            select(CrashReport).where(CrashReport.problem_id == problem.id).order_by(CrashReport.received_at.desc())
        )
    )


def attachment(content: bytes, media_type: str, name: str) -> Response:
    return Response(content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{name}"'})


def problem_zip(app: App, problem: Problem, reports: list[CrashReport]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("problem.json", json.dumps(problem_json(problem), indent=1))
        for report in reports:
            archive.writestr(f"reports/{report.report_id}.json", json.dumps(report_json(report), indent=1))
    return buffer.getvalue()


@router.get("/apps/{slug}")
def app_page(
    request: Request, db: Db, session: FullSession, slug: str, version: str = "", sort: str = "count", page: int = 0
):
    member = membership(db, session.user, slug)
    page = max(0, min(page, 10000))
    problems, total = list_problems(db, member.app, version, sort, page)
    pages = (total + PAGE - 1) // PAGE
    return render(request, "apps/problems.html", app=member.app, member=member, problems=problems, total=total,
                  versions=versions(db, member.app), version=version, sort=sort, page=page, pages=pages)  # fmt: skip


@router.get("/apps/{slug}/problems/{problem_id}")
def problem_page(request: Request, db: Db, session: FullSession, slug: str, problem_id: int, done: str = ""):
    member = membership(db, session.user, slug)
    problem = find_problem(db, member.app, problem_id)
    reports = problem_reports(db, problem)
    systems = Counter(report.system.split(",")[0].strip() or "unknown" for report in reports).most_common()
    return render(request, "apps/problem.html", app=member.app, member=member, problem=problem, reports=reports,
                  systems=systems, done=done)  # fmt: skip


@router.get("/apps/{slug}/problems/{problem_id}/download")
def problem_download(db: Db, session: FullSession, slug: str, problem_id: int):
    member = membership(db, session.user, slug)
    problem = find_problem(db, member.app, problem_id)
    content = problem_zip(member.app, problem, problem_reports(db, problem))
    return attachment(content, "application/zip", f"{slug}-{problem.version}-{problem.fingerprint}.zip")


@router.get("/apps/{slug}/reports/{report_id}/download")
def report_download(db: Db, session: FullSession, slug: str, report_id: int):
    member = membership(db, session.user, slug)
    report = db.get(CrashReport, report_id)
    if report is None or report.app_id != member.app_id:
        raise HTTPException(404)
    content = json.dumps(report_json(report), indent=1).encode()
    return attachment(content, "application/json", f"{slug}-{report.report_id}.json")


@router.post("/apps/{slug}/problems/{problem_id}/delete", dependencies=[Csrf])
def problem_delete(db: Db, session: FullSession, slug: str, problem_id: int):
    member = membership(db, session.user, slug, owner=True)
    problem = find_problem(db, member.app, problem_id)
    audit(db, "problem deleted", session.user, details=f"{slug} {problem.version} {problem.fingerprint}")
    db.delete(problem)
    db.commit()
    return redirect(f"/apps/{slug}?done=problem-deleted")


@router.post("/apps/{slug}/reports/{report_id}/delete", dependencies=[Csrf])
def report_delete(db: Db, session: FullSession, slug: str, report_id: int):
    member = membership(db, session.user, slug, owner=True)
    report = db.get(CrashReport, report_id)
    if report is None or report.app_id != member.app_id:
        raise HTTPException(404)
    problem_id = report.problem_id
    db.delete(report)
    db.commit()
    return redirect(f"/apps/{slug}/problems/{problem_id}?done=report-deleted")
