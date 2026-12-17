



import secrets
from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone


# Create your models here.

class ScanRecord(models.Model):

    SCAN_TYPES = [
        ('email', 'Email Scan'),
        ('url', 'URL Scan'),
        ('combined', 'Combined Scan'),
    ]

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name='scan_records'
    )

    scan_type = models.CharField(
        max_length=20,
        choices=SCAN_TYPES
    )

    email_content = models.TextField(
        blank=True,
        default=''
    )

    scanned_url = models.URLField(
        max_length=2048,
        blank=True,
        default=''
    )

    email_result = models.JSONField(
        null=True,
        blank=True
    )

    url_result = models.JSONField(
        null=True,
        blank=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.scan_type} - {self.created_at}"


class PhishingReport(models.Model):
    """Stores user-reported phishing/suspicious scans with automatic metadata and attached PDF report."""

    TARGET_TYPES = [
        ('email', 'Email / Message'),
        ('url', 'URL'),
        ('combined', 'Combined'),
    ]

    VERDICT_CHOICES = [
        ('phishing', 'Phishing'),
        ('suspicious', 'Suspicious'),
    ]

    STATUS_CHOICES = [
        ('pending', 'Pending Review'),
        ('investigating', 'Under Investigation'),
        ('confirmed', 'Confirmed Phishing'),
        ('dismissed', 'Dismissed / False Positive'),
    ]

    report_code = models.CharField(max_length=32, unique=True, blank=True, db_index=True)
    scan_record = models.ForeignKey(
        ScanRecord,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='phishing_reports',
    )
    reported_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='phishing_reports',
    )
    reporter_username = models.CharField(max_length=150, default='Guest')
    reporter_email = models.EmailField(blank=True, default='')

    target_type = models.CharField(max_length=20, choices=TARGET_TYPES, default='url')
    reported_channel = models.CharField(max_length=20, blank=True, default='')
    verdict = models.CharField(max_length=20, choices=VERDICT_CHOICES)
    risk_score = models.FloatField(default=0.0)

    scanned_url = models.URLField(max_length=2048, blank=True, default='')
    email_content = models.TextField(blank=True, default='')

    domain = models.CharField(max_length=255, blank=True, default='')
    domain_creation_date = models.CharField(max_length=64, blank=True, default='')
    domain_age_days = models.IntegerField(null=True, blank=True)

    red_flags = models.JSONField(default=list, blank=True)
    explanations = models.JSONField(default=list, blank=True)
    scan_payload = models.JSONField(default=dict, blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    user_note = models.TextField(blank=True, default='')

    pdf_filename = models.CharField(max_length=255, blank=True, default='')
    pdf_data = models.BinaryField(null=True, blank=True)

    email_sent = models.BooleanField(default=False)
    email_delivery_status = models.CharField(max_length=255, blank=True, default='')
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    admin_notes = models.TextField(blank=True, default='')

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']

    def save(self, *args, **kwargs):
        if not self.report_code:
            date_part = timezone.now().strftime('%Y%m%d')
            rand_part = secrets.token_hex(3).upper()
            self.report_code = f"RPT-{date_part}-{rand_part}"
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.report_code} ({self.verdict.upper()} - {self.risk_score}/100)"
