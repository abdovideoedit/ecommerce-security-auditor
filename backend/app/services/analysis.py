"""Analysis of stored findings.

Two paths, one contract: every item is tied to a finding id and the hash of the evidence
it was written from. With a model configured the model writes; without one, a template
writes from the stored fields. Neither can add a finding that does not exist.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.guard import FindingInput, InvalidModelOutput, build_messages, parse_response
from app.ai.provider import AIProviderError, AIUnavailable, get_provider
from app.core.errors import AppError, Conflict
from app.models.entities import AnalysisRun, Evidence, Finding, FindingAnalysis, ScanJob, User
from app.models.enums import Severity

MAX_FINDINGS = 40


class NoFindings(AppError):
    status_code = 409
    code = "conflict"

    def __init__(self) -> None:
        super().__init__(self.code, "No findings to analyse yet; run a scan first")


def _evidence_for(db: Session, finding_id: str) -> str:
    row = db.execute(select(Evidence).where(Evidence.finding_id == finding_id)).scalars().first()
    return row.redacted_content if row else ""


def _inputs(db: Session, findings: list[Finding]) -> tuple[list[FindingInput], dict[str, str]]:
    inputs: list[FindingInput] = []
    hashes: dict[str, str] = {}
    for finding in findings:
        evidence = _evidence_for(db, finding.id)
        hashes[finding.id] = hashlib.sha256(evidence.encode()).hexdigest()
        inputs.append(
            FindingInput(
                id=finding.id,
                title=finding.title,
                severity=finding.severity.value,
                confidence=finding.confidence,
                owasp_category=finding.owasp_category,
                asset=finding.asset,
                evidence=evidence,
                description=finding.description,
                remediation=finding.remediation,
            )
        )
    return inputs, hashes


PRIORITY_BY_SEVERITY = {
    Severity.critical: "immediate",
    Severity.high: "immediate",
    Severity.medium: "soon",
    Severity.low: "later",
    Severity.informational: "later",
}


def template_items(inputs: list[FindingInput], language: str) -> dict:
    """Deterministic text written only from stored fields. No model, no invention."""
    ar = language == "ar"
    items = []
    for f in inputs:
        if ar:
            explanation = (
                f"الفحص رصد «{f.title}» على {f.asset}. "
                f"التصنيف: {f.owasp_category}. درجة الثقة في النتيجة: {f.confidence}/100. "
                f"الوصف المسجّل: {f.description or 'لا يوجد وصف إضافي من الأداة.'}"
            )
            impact = (
                f"الخطورة المصنّفة: {f.severity}. "
                "الأثر التجاري التفصيلي يحتاج مراجعة بشرية قبل الاعتماد عليه."
            )
            remediation = f.remediation or "راجع التوصية الأصلية في نتيجة الفحص."
            summary = "ملخص مبني على الحقول المسجّلة فقط، بدون نموذج ذكاء اصطناعي."
            executive = (
                f"تم تحليل {len(inputs)} نتيجة من نتائج الفحص. "
                "هذا الملخص مكتوب آليًا من بيانات النتائج نفسها، وليس تحليلًا من نموذج لغوي. "
                "راجع كل نتيجة مع دليلها قبل اتخاذ قرار."
            )
        else:
            explanation = (
                f"The scanner reported \"{f.title}\" on {f.asset}. "
                f"Category: {f.owasp_category}. Confidence: {f.confidence}/100. "
                f"Recorded description: {f.description or 'the tool gave no further description.'}"
            )
            impact = (
                f"Classified severity: {f.severity}. "
                "The detailed business impact needs a human review before it is relied on."
            )
            remediation = f.remediation or "See the original remediation text on the scan result."
            summary = "Summary built from the stored fields only, with no language model involved."
            executive = (
                f"{len(inputs)} findings were analysed. "
                "This summary is generated deterministically from the finding records themselves, "
                "not by a language model. Review each finding with its evidence before acting."
            )
        items.append(
            {
                "finding_id": f.id,
                "explanation": explanation,
                "business_impact": impact,
                "remediation": remediation,
                "priority": PRIORITY_BY_SEVERITY[Severity(f.severity)],
                "false_positive_likelihood": "medium",
            }
        )
    return {"summary": summary, "executive_summary": executive, "items": items}


def analyse_project(
    db: Session, *, project_id: str, user: User, language: str = "ar", scan_job_id: str | None = None
) -> AnalysisRun:
    stmt = select(Finding).where(Finding.project_id == project_id)
    if scan_job_id:
        stmt = stmt.where(Finding.scan_job_id == scan_job_id)
    findings = list(db.execute(stmt.order_by(Finding.discovered_at.desc()).limit(MAX_FINDINGS)).scalars())
    if not findings:
        raise NoFindings()

    inputs, hashes = _inputs(db, findings)
    note = ""
    source = "template"
    provider_name = ""
    model_name = ""

    try:
        provider = get_provider()
        raw = provider.complete(build_messages(inputs, language))
        parsed = parse_response(raw, {f.id for f in inputs})
        source = "model"
        provider_name = provider.name
        model_name = getattr(provider, "model", "")
    except (AIUnavailable, AIProviderError, InvalidModelOutput) as exc:
        parsed = template_items(inputs, language)
        note = f"model_unavailable:{type(exc).__name__}:{exc}"[:500]

    run = AnalysisRun(
        project_id=project_id,
        scan_job_id=scan_job_id,
        source=source,
        provider=provider_name,
        model_name=model_name,
        language="ar" if language == "ar" else "en",
        findings_analyzed=len(inputs),
        summary=parsed["summary"],
        executive_summary=parsed["executive_summary"],
        note=note,
        created_by=user.id,
    )
    db.add(run)
    db.flush()

    for item in parsed["items"]:
        db.add(
            FindingAnalysis(
                run_id=run.id,
                finding_id=item["finding_id"],
                explanation=item["explanation"],
                business_impact=item["business_impact"],
                remediation=item["remediation"],
                priority=item["priority"],
                false_positive_likelihood=item["false_positive_likelihood"],
                evidence_sha256=hashes.get(item["finding_id"], ""),
            )
        )
    db.commit()
    db.refresh(run)
    return run


def latest_run(db: Session, project_id: str) -> AnalysisRun | None:
    return db.execute(
        select(AnalysisRun).where(AnalysisRun.project_id == project_id).order_by(AnalysisRun.created_at.desc()).limit(1)
    ).scalar_one_or_none()


def scan_for_project(db: Session, project_id: str) -> ScanJob | None:
    return db.execute(
        select(ScanJob).where(ScanJob.project_id == project_id).order_by(ScanJob.created_at.desc()).limit(1)
    ).scalar_one_or_none()
