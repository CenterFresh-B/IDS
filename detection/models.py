from django.db import models
from accounts.models import User


ATTACK_TYPES = [
    ('normal', 'Normal'),
    ('dos', 'DoS Attack'),
    ('probe', 'Probe Attack'),
    ('r2l', 'Remote to Local (R2L)'),
    ('u2r', 'User to Root (U2R)'),
    ('ddos', 'DDoS Attack'),
    ('botnet', 'Botnet'),
    ('infiltration', 'Infiltration'),
    ('web_attack', 'Web Attack'),
    ('unknown', 'Unknown'),
]

STATUS_CHOICES = [
    ('pending', 'Pending'),
    ('processing', 'Processing'),
    ('completed', 'Completed'),
    ('failed', 'Failed'),
]


class TrafficFile(models.Model):
    """Uploaded network traffic CSV file."""
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='traffic_files')
    file = models.FileField(upload_to='traffic_files/')
    filename = models.CharField(max_length=255)
    file_size = models.PositiveIntegerField(default=0, help_text='Size in bytes')
    row_count = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    uploaded_at = models.DateTimeField(auto_now_add=True)
    processed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-uploaded_at']
        verbose_name = 'Traffic File'
        verbose_name_plural = 'Traffic Files'

    def __str__(self):
        return f'{self.filename} ({self.status})'


class DetectionResult(models.Model):
    """Result of intrusion detection on a traffic file."""
    traffic_file = models.ForeignKey(
        TrafficFile, on_delete=models.CASCADE, related_name='results'
    )
    row_index = models.PositiveIntegerField()
    predicted_label = models.CharField(max_length=50, choices=ATTACK_TYPES)
    is_attack = models.BooleanField(default=False)
    confidence_score = models.FloatField()
    model_used = models.CharField(max_length=20, default='DNN')
    detected_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-detected_at']

    def __str__(self):
        return f'Row {self.row_index}: {self.predicted_label} ({self.confidence_score:.2%})'


class ModelMetrics(models.Model):
    """Stores training metrics for auditing and display."""
    model_name = models.CharField(max_length=20)
    accuracy = models.FloatField()
    precision = models.FloatField()
    recall = models.FloatField()
    f1_score = models.FloatField()
    trained_at = models.DateTimeField(auto_now_add=True)
    dataset = models.CharField(max_length=50, default='NSL-KDD')

    class Meta:
        ordering = ['-trained_at']

    def __str__(self):
        return f'{self.model_name} — Acc: {self.accuracy:.2%}'
