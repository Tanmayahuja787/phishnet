import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings
from app.models.schemas import Classification, DashboardMetrics, ScanResult, ScanType


class StorageService:
    """Persists scan history to Supabase when configured, or local JSON otherwise."""

    def __init__(self) -> None:
        self._supabase = None
        if settings.has_supabase:
            try:
                from supabase import create_client

                self._supabase = create_client(
                    settings.supabase_url.strip(),
                    settings.supabase_service_role_key.strip(),
                )
            except Exception:
                self._supabase = None

        self._local_path = Path(settings.local_data_file)
        self._local_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._local_path.exists():
            self._local_path.write_text("[]", encoding="utf-8")

    @property
    def backend_name(self) -> str:
        return "supabase" if self._supabase is not None else "local_json"

    def _read_local(self) -> List[Dict[str, Any]]:
        try:
            raw = self._local_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _write_local(self, rows: List[Dict[str, Any]]) -> None:
        self._local_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")

    def save_scan(self, scan: ScanResult) -> ScanResult:
        record = scan.model_dump(mode="json")
        if self._supabase is not None:
            try:
                self._supabase.table("scans").insert(record).execute()
                return scan
            except Exception:
                pass  # Fallback to local storage so scan is never lost

        rows = self._read_local()
        rows.insert(0, record)
        self._write_local(rows[:500])
        return scan

    def list_scans(
        self,
        classification: Optional[str] = None,
        scan_type: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> List[ScanResult]:
        raw_rows: List[Dict[str, Any]] = []
        if self._supabase is not None:
            try:
                query = self._supabase.table("scans").select("*").order("created_at", desc=True).limit(limit)
                if classification and classification.upper() != "ALL":
                    query = query.eq("classification", classification.upper())
                if scan_type and scan_type.lower() != "all":
                    query = query.eq("scan_type", scan_type.lower())
                resp = query.execute()
                raw_rows = resp.data or []
            except Exception:
                raw_rows = self._read_local()
        else:
            raw_rows = self._read_local()

        results: List[ScanResult] = []
        search_lower = (search or "").strip().lower()

        for row in raw_rows:
            try:
                item = ScanResult.model_validate(row)
            except Exception:
                continue
            if classification and classification.upper() != "ALL":
                if item.classification.value.upper() != classification.upper():
                    continue
            if scan_type and scan_type.lower() != "all":
                if item.scan_type.value.lower() != scan_type.lower():
                    continue
            if search_lower:
                haystack = " ".join([
                    item.input_preview,
                    item.threat_type,
                    item.summary,
                    item.impersonated_org or "",
                    item.classification.value,
                ]).lower()
                if search_lower not in haystack:
                    continue
            results.append(item)
            if len(results) >= limit:
                break

        return results

    def get_scan(self, scan_id: str) -> Optional[ScanResult]:
        if self._supabase is not None:
            try:
                resp = self._supabase.table("scans").select("*").eq("id", scan_id).limit(1).execute()
                if resp.data:
                    return ScanResult.model_validate(resp.data[0])
            except Exception:
                pass

        for row in self._read_local():
            if row.get("id") == scan_id:
                return ScanResult.model_validate(row)
        return None

    def delete_scan(self, scan_id: str) -> bool:
        deleted = False
        if self._supabase is not None:
            try:
                resp = self._supabase.table("scans").delete().eq("id", scan_id).execute()
                if resp.data:
                    deleted = True
            except Exception:
                pass

        rows = self._read_local()
        new_rows = [r for r in rows if r.get("id") != scan_id]
        if len(new_rows) != len(rows):
            self._write_local(new_rows)
            deleted = True
        return deleted

    def compute_dashboard_metrics(self) -> DashboardMetrics:
        scans = self.list_scans(limit=300)
        observed_count = len(scans)

        high_risk_count = sum(1 for s in scans if s.classification == Classification.HIGH_RISK)
        suspicious_count = sum(1 for s in scans if s.classification == Classification.SUSPICIOUS)
        safe_count = sum(1 for s in scans if s.classification == Classification.SAFE)
        high_risk_urls = sum(
            1
            for s in scans
            if s.scan_type == ScanType.URL and s.classification == Classification.HIGH_RISK
        )

        # Clearly separate observed scans from optional sample visualization trend
        demo_baseline_included = False
        cat_counter: Counter = Counter()
        org_counter: Counter = Counter()
        pattern_counter: Counter = Counter()
        day_buckets: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {"high_risk": 0, "suspicious": 0, "safe": 0}
        )

        for s in scans:
            if s.classification != Classification.SAFE:
                cat_counter[s.threat_type] += 1
            if s.impersonated_org:
                org_counter[s.impersonated_org] += 1
            for ind in s.indicators:
                pattern_counter[ind.name] += 1

            date_key = s.created_at[:10] if len(s.created_at) >= 10 else datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if s.classification == Classification.HIGH_RISK:
                day_buckets[date_key]["high_risk"] += 1
            elif s.classification == Classification.SUSPICIOUS:
                day_buckets[date_key]["suspicious"] += 1
            else:
                day_buckets[date_key]["safe"] += 1

        # Build 7-day trend series strictly from real observed dates
        today = datetime.now(timezone.utc).date()
        trends: List[Dict[str, Any]] = []
        for offset in range(6, -1, -1):
            d = (today - timedelta(days=offset)).isoformat()
            counts = day_buckets.get(d, {"high_risk": 0, "suspicious": 0, "safe": 0})
            trends.append({
                "date": d[5:],  # MM-DD
                "high_risk": counts["high_risk"],
                "suspicious": counts["suspicious"],
                "safe": counts["safe"],
            })

        threat_distribution = [
            {"name": "High Risk", "value": high_risk_count, "color": "#ef4444"},
            {"name": "Suspicious", "value": suspicious_count, "color": "#f59e0b"},
            {"name": "Safe", "value": safe_count, "color": "#10b981"},
        ]

        fraud_categories = [
            {"name": name, "count": count}
            for name, count in cat_counter.most_common(6)
        ]
        impersonated_orgs = [
            {"name": name, "count": count}
            for name, count in org_counter.most_common(6)
        ]
        phishing_patterns = [
            {"name": name, "count": count}
            for name, count in pattern_counter.most_common(8)
        ]

        recent_alerts = [
            s for s in scans if s.classification in (Classification.HIGH_RISK, Classification.SUSPICIOUS)
        ][:6]

        return DashboardMetrics(
            total_scans=observed_count,
            threats_detected=high_risk_count + suspicious_count,
            safe_messages=safe_count,
            high_risk_urls=high_risk_urls,
            suspicious_count=suspicious_count,
            data_source="observed_only",
            observed_scan_count=observed_count,
            demo_baseline_included=demo_baseline_included,
            threat_distribution=threat_distribution,
            detection_trends=trends,
            fraud_categories=fraud_categories,
            impersonated_orgs=impersonated_orgs,
            phishing_patterns=phishing_patterns,
            recent_scans=scans[:8],
            recent_alerts=recent_alerts,
        )


storage_service = StorageService()
