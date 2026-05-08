from django.contrib import admin
from .models import TrafficFile, DetectionResult, ModelMetrics


@admin.register(TrafficFile)
class TrafficFileAdmin(admin.ModelAdmin):
    list_display = ['filename', 'user', 'status', 'row_count', 'file_size', 'uploaded_at']
    list_filter = ['status']
    search_fields = ['filename', 'user__username']
    readonly_fields = ['uploaded_at', 'processed_at']


@admin.register(DetectionResult)
class DetectionResultAdmin(admin.ModelAdmin):
    list_display = ['traffic_file', 'row_index', 'predicted_label', 'is_attack', 'confidence_score', 'model_used']
    list_filter = ['is_attack', 'predicted_label', 'model_used']
    search_fields = ['traffic_file__filename']


@admin.register(ModelMetrics)
class ModelMetricsAdmin(admin.ModelAdmin):
    list_display = ['model_name', 'accuracy', 'precision', 'recall', 'f1_score', 'dataset', 'trained_at']
    readonly_fields = ['trained_at']
