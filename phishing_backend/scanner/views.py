import base64
import json
import os
import urllib.request

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.mail import EmailMessage
from django.core.validators import validate_email
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from . import ml
from .models import PhishingReport, ScanRecord
from .pdf_report import explain_flag_detail, generate_scan_report_pdf

User = get_user_model()


class ScanView(APIView):
    """POST /api/scan/ with email text and/or URL."""

    def post(self, request):
        text = (request.data.get("text") or "").strip()
        url = (request.data.get("url") or "").strip()

        if not text and not url:
            return Response(
                {"error": "Send 'text' (email content) and/or 'url'."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        result = {}
        email_result = None
        url_result = None

        if text:
            email_result = ml.scan_email(text)
            result["email"] = email_result

        if url:
            url_result = ml.scan_url(url)
            result["url"] = url_result

        if text and url:
            scan_type = "combined"
        elif text:
            scan_type = "email"
        else:
            scan_type = "url"

        if request.user.is_authenticated:
            ScanRecord.objects.create(
                user=request.user,
                scan_type=scan_type,
                email_content=text,
                scanned_url=url,
                email_result=email_result,
                url_result=url_result,
            )

        return Response(result)


class HistoryView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        records = ScanRecord.objects.filter(user=request.user)[:100]
        data = []
        for rec in records:
            res = {}
            if rec.email_result:
                res["email"] = rec.email_result
            if rec.url_result:
                res["url"] = rec.url_result
            data.append(
                {
                    "id": str(rec.id),
                    "timestamp": rec.created_at.isoformat(),
                    "type": "both" if rec.scan_type == "combined" else rec.scan_type,
                    "result": res,
                    "emailPreview": rec.email_content or "",
                    "urlPreview": rec.scanned_url or "",
                }
            )
        return Response(data)

    def delete(self, request):
        ScanRecord.objects.filter(user=request.user).delete()
        return Response({"message": "Scan history cleared."})


def _get_client_ip(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "") or "unknown"


def _get_admin_recipients():
    recipients = []
    configured = getattr(settings, "ADMIN_REPORT_EMAIL", "") or os.environ.get("ADMIN_REPORT_EMAIL", "")
    for item in configured.split(","):
        addr = item.strip()
        if addr and addr not in recipients:
            recipients.append(addr)

    staff_emails = (
        User.objects.filter(is_staff=True, is_active=True)
        .exclude(email="")
        .values_list("email", flat=True)
    )
    for addr in staff_emails:
        addr = (addr or "").strip()
        if addr and addr not in recipients:
            recipients.append(addr)
    return recipients


def _send_admin_report_email(report):
    """Send phishing incident alert + PDF scan report attachment to admin when email is configured."""
    recipients = _get_admin_recipients()
    sender_email = getattr(settings, "DEFAULT_FROM_EMAIL", "noreply@threatlens.app")
    subject = f"[ThreatLens Alert] {report.verdict.upper()} Reported ({report.risk_score:.1f}/100) - {report.report_code}"

    target_preview = report.scanned_url or (report.email_content[:300] + ("..." if len(report.email_content) > 300 else ""))
    flags_text = "\n".join(f"  - {flag}" for flag in (report.red_flags or [])) or "  - Model risk threshold triggered"
    body = (
        f"ThreatLens Phishing Incident Report\n"
        f"===================================\n"
        f"Report Code : {report.report_code}\n"
        f"Verdict     : {report.verdict.upper()}\n"
        f"Risk Score  : {report.risk_score:.1f} / 100\n"
        f"Scan Type   : {report.target_type} ({report.reported_channel or report.target_type})\n"
        f"Reporter    : {report.reporter_username} ({report.reporter_email or 'No email'})\n"
        f"Domain      : {report.domain or 'N/A'}\n"
        f"Client IP   : {(report.metadata or {}).get('client_ip', 'N/A')}\n"
        f"Reported At : {report.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
        f"Target Content:\n{target_preview}\n\n"
        f"Detected Red Flags:\n{flags_text}\n\n"
        f"Reporter Note:\n{report.user_note or 'None'}\n\n"
        f"The complete ThreatLens PDF scan report ({report.pdf_filename}) is attached."
    )

    print(f"\n[THREATLENS ADMIN REPORT] {report.report_code} | {report.verdict.upper()} ({report.risk_score}/100) | PDF: {report.pdf_filename}\n")

    if not recipients:
        return False, "Saved to Admin Dashboard (no admin email configured)"

    brevo_key = os.environ.get("BREVO_API_KEY", "").strip()
    if brevo_key:
        try:
            payload_dict = {
                "sender": {"name": "ThreatLens Security", "email": sender_email},
                "to": [{"email": addr} for addr in recipients],
                "subject": subject,
                "textContent": body,
            }
            if report.pdf_data:
                payload_dict["attachment"] = [
                    {
                        "content": base64.b64encode(bytes(report.pdf_data)).decode("ascii"),
                        "name": report.pdf_filename,
                    }
                ]
            req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=json.dumps(payload_dict).encode("utf-8"),
                headers={
                    "accept": "application/json",
                    "api-key": brevo_key,
                    "content-type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True, f"Sent with PDF to {', '.join(recipients)}"
                return False, f"Saved to Admin Dashboard (Brevo HTTP {resp.status})"
        except Exception as err:
            return False, f"Saved to Admin Dashboard (Email delivery error: {err})"

    smtp_user = getattr(settings, "EMAIL_HOST_USER", "")
    smtp_pass = getattr(settings, "EMAIL_HOST_PASSWORD", "")
    if smtp_user and smtp_pass:
        try:
            msg = EmailMessage(
                subject=subject,
                body=body,
                from_email=sender_email,
                to=recipients,
            )
            if report.pdf_data:
                msg.attach(report.pdf_filename, bytes(report.pdf_data), "application/pdf")
            msg.send(fail_silently=False)
            return True, f"Sent with PDF to {', '.join(recipients)}"
        except Exception as err:
            return False, f"Saved to Admin Dashboard (SMTP error: {err})"

    return False, "Saved to Admin Dashboard (SMTP not configured; logged locally)"


def _serialize_report(report, include_details=False):
    data = {
        "id": report.id,
        "report_code": report.report_code,
        "target_type": report.target_type,
        "reported_channel": report.reported_channel,
        "verdict": report.verdict,
        "risk_score": report.risk_score,
        "scanned_url": report.scanned_url,
        "email_content": report.email_content,
        "domain": report.domain,
        "domain_creation_date": report.domain_creation_date,
        "domain_age_days": report.domain_age_days,
        "reporter_username": report.reporter_username,
        "reporter_email": report.reporter_email,
        "status": report.status,
        "email_sent": report.email_sent,
        "email_delivery_status": report.email_delivery_status,
        "pdf_filename": report.pdf_filename,
        "pdf_download_url": f"/api/reports/phishing/{report.id}/pdf/?code={report.report_code}",
        "created_at": report.created_at.isoformat(),
        "updated_at": report.updated_at.isoformat(),
    }
    if include_details:
        data.update(
            {
                "red_flags": report.red_flags,
                "explanations": report.explanations,
                "scan_payload": report.scan_payload,
                "metadata": report.metadata,
                "user_note": report.user_note,
                "admin_notes": report.admin_notes,
            }
        )
    return data


class ReportPhishingView(APIView):
    """POST /api/reports/phishing/ to submit phishing/suspicious threat + PDF to admin; GET to list."""

    permission_classes = [AllowAny]

    def get(self, request):
        if not request.user.is_authenticated:
            return Response({"error": "Authentication required."}, status=status.HTTP_401_UNAUTHORIZED)

        if request.user.is_staff or request.user.is_superuser:
            qs = PhishingReport.objects.all()[:200]
        else:
            qs = PhishingReport.objects.filter(reported_by=request.user)[:100]

        return Response([_serialize_report(r, include_details=True) for r in qs])

    def post(self, request):
        data = request.data or {}
        verdict = str(data.get("verdict") or data.get("label") or "").strip().lower()
        if verdict not in ("phishing", "suspicious"):
            return Response(
                {"error": "Only phishing or suspicious scan results can be reported to admin."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        scanned_url = (data.get("scanned_url") or data.get("url") or "").strip()
        email_content = (data.get("email_content") or data.get("text") or "").strip()
        if not scanned_url and not email_content:
            return Response(
                {"error": "Scanned URL or email content is required to submit a phishing report."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        raw_type = str(data.get("target_type") or data.get("type") or "").strip().lower()
        if raw_type == "both":
            target_type = "combined"
        elif raw_type in ("email", "url", "combined"):
            target_type = raw_type
        elif email_content and scanned_url:
            target_type = "combined"
        elif email_content:
            target_type = "email"
        else:
            target_type = "url"

        reported_channel = str(data.get("reported_channel") or target_type).strip().lower()
        try:
            risk_score = float(data.get("risk_score") or 0.0)
        except (TypeError, ValueError):
            risk_score = 0.0

        red_flags = data.get("red_flags")
        if not isinstance(red_flags, list):
            red_flags = []

        explanations = data.get("explanations")
        if not isinstance(explanations, list) or not explanations:
            explanations = [explain_flag_detail(flag) for flag in red_flags]

        scan_payload = data.get("scan_payload") or data.get("result") or {}
        if not isinstance(scan_payload, dict):
            scan_payload = {}

        client_info = data.get("client_info") or {}
        if not isinstance(client_info, dict):
            client_info = {}

        metadata = {
            "client_ip": _get_client_ip(request),
            "user_agent": client_info.get("user_agent") or request.META.get("HTTP_USER_AGENT", ""),
            "timezone": client_info.get("timezone", ""),
            "reported_from": client_info.get("reported_from", "ThreatLens Web App"),
            "page_url": client_info.get("page_url", ""),
            "scan_timestamp": client_info.get("scan_timestamp", ""),
        }

        scan_record = None
        scan_record_id = data.get("scan_record_id")
        if request.user.is_authenticated and scan_record_id and str(scan_record_id).isdigit():
            scan_record = ScanRecord.objects.filter(id=int(scan_record_id), user=request.user).first()

        reporter_user = request.user if request.user.is_authenticated else None
        reporter_username = reporter_user.username if reporter_user else (str(data.get("reporter_name") or "").strip() or "Guest")
        if reporter_user:
            reporter_email = (reporter_user.email or str(data.get("reporter_email") or "")).strip().lower()
        else:
            reporter_email = str(data.get("reporter_email") or "").strip().lower()
            if not reporter_email:
                return Response(
                    {"error": "Please enter your email address before reporting phishing as a guest."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            try:
                validate_email(reporter_email)
            except DjangoValidationError:
                return Response(
                    {"error": "Please enter a valid email address."},
                    status=status.HTTP_400_BAD_REQUEST,
                )

        domain_age_days = data.get("domain_age_days")
        if domain_age_days is not None:
            try:
                domain_age_days = int(domain_age_days)
            except (TypeError, ValueError):
                domain_age_days = None

        report = PhishingReport(
            scan_record=scan_record,
            reported_by=reporter_user,
            reporter_username=reporter_username,
            reporter_email=reporter_email,
            target_type=target_type,
            reported_channel=reported_channel,
            verdict=verdict,
            risk_score=risk_score,
            scanned_url=scanned_url,
            email_content=email_content,
            domain=str(data.get("domain") or "").strip(),
            domain_creation_date=str(data.get("domain_creation_date") or "").strip(),
            domain_age_days=domain_age_days,
            red_flags=red_flags,
            explanations=explanations,
            scan_payload=scan_payload,
            metadata=metadata,
            user_note=str(data.get("user_note") or "").strip(),
        )
        report.save()

        pdf_filename = f"ThreatLens_Report_{report.report_code}.pdf"
        pdf_bytes = generate_scan_report_pdf(
            report_code=report.report_code,
            verdict=report.verdict,
            risk_score=report.risk_score,
            target_type=report.target_type,
            reported_channel=report.reported_channel,
            scanned_url=report.scanned_url,
            email_content=report.email_content,
            domain=report.domain,
            domain_creation_date=report.domain_creation_date,
            domain_age_days=report.domain_age_days,
            red_flags=report.red_flags,
            explanations=report.explanations,
            scan_payload=report.scan_payload,
            reporter_username=report.reporter_username,
            reporter_email=report.reporter_email,
            user_note=report.user_note,
            metadata=report.metadata,
            created_at=report.created_at,
        )
        report.pdf_filename = pdf_filename
        report.pdf_data = pdf_bytes

        email_sent, delivery_status = _send_admin_report_email(report)
        report.email_sent = email_sent
        report.email_delivery_status = delivery_status
        report.save(update_fields=["pdf_filename", "pdf_data", "email_sent", "email_delivery_status"])

        return Response(
            {
                "message": "Phishing report and PDF scan report sent to admin.",
                **_serialize_report(report, include_details=True),
            },
            status=status.HTTP_201_CREATED,
        )


class PhishingReportDetailView(APIView):
    """GET or PATCH /api/reports/phishing/<pk>/ for admin review or reporter view."""

    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        report = get_object_or_404(PhishingReport, pk=pk)
        is_admin = request.user.is_staff or request.user.is_superuser
        if not is_admin and report.reported_by_id != request.user.id:
            return Response({"error": "Permission denied."}, status=status.HTTP_403_FORBIDDEN)
        return Response(_serialize_report(report, include_details=True))

    def patch(self, request, pk):
        if not (request.user.is_staff or request.user.is_superuser):
            return Response({"error": "Admin privileges required."}, status=status.HTTP_403_FORBIDDEN)

        report = get_object_or_404(PhishingReport, pk=pk)
        new_status = request.data.get("status")
        valid_statuses = {choice[0] for choice in PhishingReport.STATUS_CHOICES}
        if new_status is not None:
            if new_status not in valid_statuses:
                return Response({"error": "Invalid status value."}, status=status.HTTP_400_BAD_REQUEST)
            report.status = new_status

        if "admin_notes" in request.data:
            report.admin_notes = str(request.data.get("admin_notes") or "").strip()

        report.save()
        return Response(_serialize_report(report, include_details=True))


class PhishingReportPdfView(APIView):
    """GET /api/reports/phishing/<pk>/pdf/ downloads the PDF scan report attached to a phishing report."""

    permission_classes = [AllowAny]

    def get(self, request, pk):
        report = get_object_or_404(PhishingReport, pk=pk)
        code = (request.query_params.get("code") or "").strip()
        is_owner_or_admin = (
            request.user.is_authenticated
            and (request.user.is_staff or request.user.is_superuser or report.reported_by_id == request.user.id)
        )
        if not is_owner_or_admin and (not code or code != report.report_code):
            return Response({"error": "Unauthorized to access this PDF report."}, status=status.HTTP_403_FORBIDDEN)

        pdf_bytes = bytes(report.pdf_data) if report.pdf_data else generate_scan_report_pdf(
            report_code=report.report_code,
            verdict=report.verdict,
            risk_score=report.risk_score,
            target_type=report.target_type,
            reported_channel=report.reported_channel,
            scanned_url=report.scanned_url,
            email_content=report.email_content,
            domain=report.domain,
            domain_creation_date=report.domain_creation_date,
            domain_age_days=report.domain_age_days,
            red_flags=report.red_flags,
            explanations=report.explanations,
            scan_payload=report.scan_payload,
            reporter_username=report.reporter_username,
            reporter_email=report.reporter_email,
            user_note=report.user_note,
            metadata=report.metadata,
            created_at=report.created_at,
        )
        filename = report.pdf_filename or f"ThreatLens_Report_{report.report_code}.pdf"
        response = HttpResponse(pdf_bytes, content_type="application/pdf")
        response["Content-Disposition"] = f'attachment; filename="{filename}"'
        return response


class GenerateScanPdfView(APIView):
    """POST /api/reports/scan-pdf/ generates a downloadable PDF for any scan report."""

    permission_classes = [AllowAny]

    def post(self, request):
        data = request.data or {}
        scan_payload = data.get("result") or {}
        findings = [v for v in scan_payload.values() if isinstance(v, dict)]
        if not findings:
            return Response({"error": "Scan result payload is required."}, status=status.HTTP_400_BAD_REQUEST)

        worst_finding = max(findings, key=lambda f: float(f.get("risk_score") or 0))
        all_flags = []
        for f in findings:
            for flag in (f.get("red_flags") or []):
                if flag not in all_flags:
                    all_flags.append(flag)

        report_code = str(data.get("report_id") or "SCAN-PDF")
        pdf_bytes = generate_scan_report_pdf(
            report_code=report_code,
            verdict=worst_finding.get("label", "legitimate"),
            risk_score=worst_finding.get("risk_score", 0),
            target_type=str(data.get("type") or "scan"),
            scanned_url=str(data.get("urlPreview") or ""),
            email_content=str(data.get("emailPreview") or ""),
            domain=str(worst_finding.get("domain") or worst_finding.get("sender_domain") or ""),
            domain_creation_date=str(worst_finding.get("domain_creation_date") or ""),
            domain_age_days=worst_finding.get("domain_age_days"),
            red_flags=all_flags,
            explanations=[explain_flag_detail(f) for f in all_flags],
            scan_payload=scan_payload,
            reporter_username=request.user.username if request.user.is_authenticated else "Guest",
            reporter_email=request.user.email if request.user.is_authenticated else "",
            metadata={"scan_timestamp": data.get("timestamp", ""), "reported_from": "Direct PDF Export"},
        )
        response = HttpResponse(pdf_bytes, content_type="application/pdf")
        response["Content-Disposition"] = f'attachment; filename="ThreatLens_Scan_{report_code}.pdf"'
        return response
