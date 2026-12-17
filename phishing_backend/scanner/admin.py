import json

from django.contrib import admin
from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.urls import path, reverse
from django.utils.html import format_html

from .models import PhishingReport, ScanRecord


@admin.register(ScanRecord)
class ScanRecordAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'user',
        'scan_type',
        'created_at',
    )

    list_filter = (
        'scan_type',
        'created_at',
    )

    search_fields = (
        'email_content',
        'scanned_url',
        'user__username',
    )

    readonly_fields = ('created_at',)


@admin.register(PhishingReport)
class PhishingReportAdmin(admin.ModelAdmin):
    list_display = (
        'report_code',
        'verdict',
        'risk_score',
        'target_type',
        'target_preview',
        'reporter_username',
        'reporter_email',
        'email_sent',
        'status',
        'download_pdf_link',
        'created_at',
    )

    list_filter = (
        'verdict',
        'target_type',
        'status',
        'email_sent',
        'created_at',
    )

    search_fields = (
        'report_code',
        'scanned_url',
        'email_content',
        'reporter_username',
        'reporter_email',
        'domain',
    )

    readonly_fields = (
        'report_code',
        'created_at',
        'updated_at',
        'download_pdf_link',
        'formatted_explanations',
        'formatted_metadata',
    )

    exclude = ('pdf_data',)

    def get_urls(self):
        urls = super().get_urls()
        custom_urls = [
            path(
                '<int:report_id>/download-pdf/',
                self.admin_site.admin_view(self.download_pdf_view),
                name='scanner_phishingreport_download_pdf',
            ),
        ]
        return custom_urls + urls

    def download_pdf_view(self, request, report_id):
        report = get_object_or_404(PhishingReport, pk=report_id)
        if not report.pdf_data:
            return HttpResponse('No PDF attached to this report.', status=404)
        filename = report.pdf_filename or f'ThreatLens_Report_{report.report_code}.pdf'
        response = HttpResponse(bytes(report.pdf_data), content_type='application/pdf')
        response['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response

    @admin.display(description='Target')
    def target_preview(self, obj):
        raw = obj.scanned_url or obj.email_content or ''
        return raw[:60] + ('...' if len(raw) > 60 else '')

    @admin.display(description='Attached PDF')
    def download_pdf_link(self, obj):
        if not obj.pk or not obj.pdf_data:
            return 'Not generated'
        url = reverse('admin:scanner_phishingreport_download_pdf', args=[obj.pk])
        return format_html('<a class="button" href="{}">Download PDF ({})</a>', url, obj.pdf_filename or 'report.pdf')

    @admin.display(description='Explainable AI Breakdown')
    def formatted_explanations(self, obj):
        return json.dumps(obj.explanations or [], indent=2)

    @admin.display(description='Automatic Telemetry')
    def formatted_metadata(self, obj):
        return json.dumps(obj.metadata or {}, indent=2)
