import asyncio
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status

from app.config import settings
from app.models.schemas import (
    DashboardMetrics,
    DemoScenario,
    MessageScanRequest,
    RiskBreakdown,
    ScanResult,
    ScanType,
    SystemStatus,
    UrlScanRequest,
)
from app.security.sanitizer import (
    InMemoryRateLimiter,
    extract_phones,
    extract_urls,
    sanitize_text,
    validate_image_upload,
)
from app.services.demo_scenarios import DEMO_SCENARIOS, get_demo_scenario
from app.services.gemini_service import (
    analyze_message_with_gemini,
    analyze_screenshot_with_gemini,
    analyze_url_with_gemini,
)
from app.services.heuristics import (
    analyze_text_heuristics,
    merge_deterministic_and_ai,
)
from app.services.ocr_service import extract_text_from_image, is_tesseract_available
from app.services.storage_service import storage_service
from app.services.url_analyzer import analyze_url_deterministic

router = APIRouter()
rate_limiter = InMemoryRateLimiter(requests_per_minute=settings.rate_limit_per_minute)


@router.get("/health", tags=["System"])
async def health_check():
    return {"status": "ok", "service": "PhishNet API", "version": "1.0.0"}


@router.get("/status", response_model=SystemStatus, tags=["System"])
async def system_status():
    return SystemStatus(
        status="operational",
        version="1.0.0",
        gemini_configured=settings.has_gemini,
        gemini_model=settings.gemini_model,
        supabase_configured=settings.has_supabase,
        storage_backend=storage_service.backend_name,
        safe_browsing_configured=settings.has_safe_browsing,
        ocr_available=is_tesseract_available(),
        rate_limit_per_minute=settings.rate_limit_per_minute,
        max_upload_size_mb=settings.max_upload_size_mb,
    )


async def _run_message_pipeline(payload: MessageScanRequest) -> ScanResult:
    cleaned_content = sanitize_text(payload.content, max_length=10000)
    cleaned_sender = sanitize_text(payload.sender, max_length=200) if payload.sender else None
    cleaned_subject = sanitize_text(payload.subject, max_length=300) if payload.subject else None

    # 1. Deterministic text heuristics
    heur = analyze_text_heuristics(cleaned_content, cleaned_sender, cleaned_subject)
    det_score = heur["score"]
    det_indicators = list(heur["indicators"])
    breakdown: RiskBreakdown = heur["breakdown"]
    extracted_urls: List[str] = heur["extracted_urls"]
    impersonated = heur["impersonated_org"]

    # 2. Run deterministic URL checks on up to 3 embedded URLs
    max_url_score = 0
    for embedded_url in extracted_urls[:3]:
        u_score, _, u_indicators, _, _, u_brand = await analyze_url_deterministic(embedded_url)
        if u_score > max_url_score:
            max_url_score = u_score
        if u_brand and not impersonated:
            impersonated = u_brand
        if u_score >= 30:
            for ui in u_indicators[:3]:
                det_indicators.append(ui)

    if max_url_score > 0:
        breakdown.link_domain_risk = max_url_score
        det_score = min(100, max(det_score, int(det_score * 0.65 + max_url_score * 0.55)))

    # 3. Gemini AI contextual reasoning (run in thread with timeout so UI never hangs)
    det_summary = (
        f"score={det_score}, indicators={[i.name for i in det_indicators[:6]]}, "
        f"urls={extracted_urls[:3]}, prompt_injection={heur['prompt_injection_detected']}"
    )
    try:
        ai_output, ai_warning = await asyncio.wait_for(
            asyncio.to_thread(
                analyze_message_with_gemini,
                content=cleaned_content,
                channel=payload.channel.value,
                sender=cleaned_sender,
                subject=cleaned_subject,
                deterministic_summary=det_summary,
            ),
            timeout=18.0,
        )
    except asyncio.TimeoutError:
        ai_output, ai_warning = (
            None,
            "Gemini AI timed out after 18s. Showing deterministic security heuristics instead.",
        )

    # 4. Safe fusion of deterministic + AI analysis
    merged = merge_deterministic_and_ai(
        det_score=det_score,
        det_indicators=det_indicators,
        det_breakdown=breakdown,
        det_impersonated=impersonated,
        ai_result=ai_output,
        prompt_injection_detected=heur["prompt_injection_detected"],
        has_urls=bool(extracted_urls),
    )

    preview = cleaned_content[:180] + ("..." if len(cleaned_content) > 180 else "")
    result = ScanResult(
        id=str(uuid.uuid4()),
        scan_type=ScanType.MESSAGE,
        classification=merged["classification"],
        risk_score=merged["risk_score"],
        confidence=merged["confidence"],
        threat_type=merged["threat_type"],
        summary=merged["summary"],
        impersonated_org=merged["impersonated_org"],
        indicators=merged["indicators"],
        highlighted_spans=heur["highlighted_spans"],
        risk_breakdown=merged["risk_breakdown"],
        recommended_actions=merged["recommended_actions"],
        extracted_urls=extracted_urls,
        extracted_phones=heur["extracted_phones"],
        analysis_mode="gemini_ai" if ai_output is not None else "deterministic_only",
        ai_warning=ai_warning,
        prompt_injection_detected=heur["prompt_injection_detected"],
        is_demo=payload.is_demo,
        demo_label=payload.demo_label,
        input_preview=preview,
        channel=payload.channel.value,
    )
    return storage_service.save_scan(result)


@router.post(
    "/scan/message",
    response_model=ScanResult,
    dependencies=[Depends(rate_limiter.check)],
    tags=["Scanners"],
)
async def scan_message(payload: MessageScanRequest):
    return await _run_message_pipeline(payload)


@router.post(
    "/scan/url",
    response_model=ScanResult,
    dependencies=[Depends(rate_limiter.check)],
    tags=["Scanners"],
)
async def scan_url(payload: UrlScanRequest):
    try:
        u_score, _, u_indicators, url_details, u_breakdown, lookalike = (
            await analyze_url_deterministic(payload.url)
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        ai_output, ai_warning = await asyncio.wait_for(
            asyncio.to_thread(
                analyze_url_with_gemini,
                url=url_details.normalized_url,
                deterministic_findings=[f"{i.name}: {i.explanation}" for i in u_indicators],
            ),
            timeout=10.0,
        )
    except asyncio.TimeoutError:
        ai_output, ai_warning = (
            None,
            "Gemini AI timed out after 10s. Showing deterministic URL heuristics instead.",
        )

    merged = merge_deterministic_and_ai(
        det_score=u_score,
        det_indicators=u_indicators,
        det_breakdown=u_breakdown,
        det_impersonated=lookalike,
        ai_result=ai_output,
        prompt_injection_detected=False,
        has_urls=True,
    )

    result = ScanResult(
        id=str(uuid.uuid4()),
        scan_type=ScanType.URL,
        classification=merged["classification"],
        risk_score=merged["risk_score"],
        confidence=merged["confidence"],
        threat_type=merged["threat_type"],
        summary=merged["summary"],
        impersonated_org=merged["impersonated_org"],
        indicators=merged["indicators"],
        risk_breakdown=merged["risk_breakdown"],
        recommended_actions=merged["recommended_actions"],
        extracted_urls=[url_details.normalized_url],
        url_details=url_details,
        analysis_mode="gemini_ai" if ai_output is not None else "deterministic_only",
        ai_warning=ai_warning,
        is_demo=payload.is_demo,
        demo_label=payload.demo_label,
        input_preview=url_details.normalized_url[:180],
    )
    return storage_service.save_scan(result)


@router.post(
    "/scan/screenshot",
    response_model=ScanResult,
    dependencies=[Depends(rate_limiter.check)],
    tags=["Scanners"],
)
async def scan_screenshot(file: UploadFile = File(...)):
    content = await file.read()
    mime_type = validate_image_upload(
        content=content,
        content_type=file.content_type or "",
        max_mb=settings.max_upload_size_mb,
    )

    # 1. Local OCR extraction via Tesseract (if available)
    ocr_text, ocr_engine = extract_text_from_image(content)

    # 2. Gemini multimodal visual + text analysis (with timeout)
    try:
        ai_output, ai_warning = await asyncio.wait_for(
            asyncio.to_thread(
                analyze_screenshot_with_gemini,
                image_bytes=content,
                mime_type=mime_type,
                ocr_text=ocr_text,
            ),
            timeout=55.0,
        )
    except asyncio.TimeoutError:
        ai_output, ai_warning = (
            None,
            "Gemini Vision timed out after 55s. Try a smaller screenshot or retry in a moment.",
        )

    combined_text = ocr_text
    if ai_output and ai_output.extracted_text:
        if not combined_text or len(ai_output.extracted_text) > len(combined_text):
            combined_text = ai_output.extracted_text

    # 3. Deterministic heuristics on extracted text
    heur = analyze_text_heuristics(combined_text)
    extracted_urls = sorted(
        set(heur["extracted_urls"] + (ai_output.extracted_urls if ai_output else []) + extract_urls(combined_text))
    )[:20]
    extracted_phones = sorted(
        set(heur["extracted_phones"] + (ai_output.extracted_phones if ai_output else []) + extract_phones(combined_text))
    )[:15]

    det_score = heur["score"]
    det_indicators = list(heur["indicators"])
    breakdown: RiskBreakdown = heur["breakdown"]
    impersonated = heur["impersonated_org"]

    max_url_score = 0
    for url in extracted_urls[:3]:
        u_score, _, u_indicators, _, _, u_brand = await analyze_url_deterministic(url)
        if u_score > max_url_score:
            max_url_score = u_score
        if u_brand and not impersonated:
            impersonated = u_brand
        if u_score >= 30:
            det_indicators.extend(u_indicators[:3])

    if max_url_score > 0:
        breakdown.link_domain_risk = max_url_score
        det_score = min(100, max(det_score, int(det_score * 0.65 + max_url_score * 0.55)))

    merged = merge_deterministic_and_ai(
        det_score=det_score,
        det_indicators=det_indicators,
        det_breakdown=breakdown,
        det_impersonated=impersonated,
        ai_result=ai_output,
        prompt_injection_detected=heur["prompt_injection_detected"],
        has_urls=bool(extracted_urls),
    )

    preview = combined_text[:180] if combined_text else f"Uploaded screenshot: {file.filename or 'image'}"
    if ai_output is None and not ocr_text and not ai_warning:
        ai_warning = (
            "Neither local Tesseract OCR nor Gemini Vision API is configured. "
            "Configure GEMINI_API_KEY in backend/.env or install Tesseract to enable screenshot text extraction."
        )

    result = ScanResult(
        id=str(uuid.uuid4()),
        scan_type=ScanType.SCREENSHOT,
        classification=merged["classification"],
        risk_score=merged["risk_score"],
        confidence=merged["confidence"],
        threat_type=merged["threat_type"],
        summary=merged["summary"],
        impersonated_org=merged["impersonated_org"],
        indicators=merged["indicators"],
        highlighted_spans=heur["highlighted_spans"],
        risk_breakdown=merged["risk_breakdown"],
        recommended_actions=merged["recommended_actions"],
        extracted_urls=extracted_urls,
        extracted_phones=extracted_phones,
        extracted_text=combined_text or None,
        visual_findings=merged["visual_findings"],
        analysis_mode="gemini_ai" if ai_output is not None else "deterministic_only",
        ai_warning=ai_warning,
        ocr_engine="gemini_vision" if (ai_output and ai_output.extracted_text and ocr_engine == "unavailable") else ocr_engine,
        prompt_injection_detected=heur["prompt_injection_detected"],
        input_preview=preview,
    )
    return storage_service.save_scan(result)


@router.get("/demo/scenarios", response_model=List[DemoScenario], tags=["Demo"])
async def list_demo_scenarios():
    return DEMO_SCENARIOS


@router.post(
    "/demo/run/{scenario_id}",
    response_model=ScanResult,
    dependencies=[Depends(rate_limiter.check)],
    tags=["Demo"],
)
async def run_demo_scenario(scenario_id: str):
    scenario = get_demo_scenario(scenario_id)
    if not scenario:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo scenario not found.")
    req = MessageScanRequest(
        content=scenario.content,
        channel=scenario.channel,
        sender=scenario.sender,
        subject=scenario.subject,
        is_demo=True,
        demo_label=f"Demo: {scenario.title}",
    )
    return await _run_message_pipeline(req)


@router.get("/history", response_model=List[ScanResult], tags=["History"])
async def get_history(
    classification: Optional[str] = Query(default=None),
    scan_type: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
):
    return storage_service.list_scans(
        classification=classification,
        scan_type=scan_type,
        search=search,
        limit=limit,
    )


@router.get("/history/{scan_id}", response_model=ScanResult, tags=["History"])
async def get_scan_detail(scan_id: str):
    scan = storage_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return scan


@router.delete("/history/{scan_id}", tags=["History"])
async def delete_scan_record(scan_id: str):
    deleted = storage_service.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return {"deleted": True, "id": scan_id}


@router.get("/analytics/dashboard", response_model=DashboardMetrics, tags=["Analytics"])
async def get_dashboard_metrics():
    return storage_service.compute_dashboard_metrics()
