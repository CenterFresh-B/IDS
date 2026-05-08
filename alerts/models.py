from django.db import models
from detection.models import DetectionResult, TrafficFile
from accounts.models import User


SEVERITY_CHOICES = [
    ('low', 'Low'),
    ('medium', 'Medium'),
    ('high', 'High'),
    ('critical', 'Critical'),
]


class Alert(models.Model):
    """Alert generated when an intrusion is detected."""
    detection_result = models.OneToOneField(
        DetectionResult, on_delete=models.CASCADE, related_name='alert', null=True, blank=True
    )
    traffic_file = models.ForeignKey(
        TrafficFile, on_delete=models.CASCADE, related_name='alerts'
    )
    attack_type = models.CharField(max_length=50)
    confidence_score = models.FloatField()
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES, default='medium')
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    description = models.TextField(blank=True)
    is_acknowledged = models.BooleanField(default=False)
    acknowledged_by = models.ForeignKey(
        User, null=True, blank=True, on_delete=models.SET_NULL, related_name='acknowledged_alerts'
    )
    created_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']
        verbose_name = 'Alert'
        verbose_name_plural = 'Alerts'

    def __str__(self):
        return f'[{self.severity.upper()}] {self.attack_type} — {self.created_at:%Y-%m-%d %H:%M}'


class SystemLog(models.Model):
    """System-level activity logs."""
    LOG_LEVELS = [('INFO', 'Info'), ('WARNING', 'Warning'), ('ERROR', 'Error')]
    level = models.CharField(max_length=10, choices=LOG_LEVELS, default='INFO')
    message = models.TextField()
    user = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'[{self.level}] {self.message[:60]}'
