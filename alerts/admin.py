from django.contrib import admin
from .models import Alert, SystemLog


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ['attack_type', 'severity', 'confidence_score', 'traffic_file', 'is_acknowledged', 'created_at']
    list_filter = ['severity', 'is_acknowledged', 'attack_type']
    search_fields = ['attack_type', 'traffic_file__filename']
    readonly_fields = ['created_at', 'acknowledged_at']


@admin.register(SystemLog)
class SystemLogAdmin(admin.ModelAdmin):
    list_display = ['level', 'user', 'message', 'created_at']
    list_filter = ['level']
    readonly_fields = ['created_at']
