import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("scanner", "0002_passwordresetotp"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="PhishingReport",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("report_code", models.CharField(blank=True, db_index=True, max_length=32, unique=True)),
                ("reporter_username", models.CharField(default="Guest", max_length=150)),
                ("reporter_email", models.EmailField(blank=True, default="", max_length=254)),
                ("target_type", models.CharField(choices=[("email", "Email / Message"), ("url", "URL"), ("combined", "Combined")], default="url", max_length=20)),
                ("reported_channel", models.CharField(blank=True, default="", max_length=20)),
                ("verdict", models.CharField(choices=[("phishing", "Phishing"), ("suspicious", "Suspicious")], max_length=20)),
                ("risk_score", models.FloatField(default=0.0)),
                ("scanned_url", models.URLField(blank=True, default="", max_length=2048)),
                ("email_content", models.TextField(blank=True, default="")),
                ("domain", models.CharField(blank=True, default="", max_length=255)),
                ("domain_creation_date", models.CharField(blank=True, default="", max_length=64)),
                ("domain_age_days", models.IntegerField(blank=True, null=True)),
                ("red_flags", models.JSONField(blank=True, default=list)),
                ("explanations", models.JSONField(blank=True, default=list)),
                ("scan_payload", models.JSONField(blank=True, default=dict)),
                ("metadata", models.JSONField(blank=True, default=dict)),
                ("user_note", models.TextField(blank=True, default="")),
                ("pdf_filename", models.CharField(blank=True, default="", max_length=255)),
                ("pdf_data", models.BinaryField(blank=True, null=True)),
                ("email_sent", models.BooleanField(default=False)),
                ("email_delivery_status", models.CharField(blank=True, default="", max_length=255)),
                ("status", models.CharField(choices=[("pending", "Pending Review"), ("investigating", "Under Investigation"), ("confirmed", "Confirmed Phishing"), ("dismissed", "Dismissed / False Positive")], default="pending", max_length=20)),
                ("admin_notes", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("reported_by", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="phishing_reports", to=settings.AUTH_USER_MODEL)),
                ("scan_record", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="phishing_reports", to="scanner.scanrecord")),
            ],
            options={
                "ordering": ["-created_at"],
            },
        ),
    ]
