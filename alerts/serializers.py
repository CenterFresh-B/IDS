from rest_framework import serializers
from .models import Alert, SystemLog


class AlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = Alert
        fields = ['id', 'attack_type', 'confidence_score', 'severity',
                  'source_ip', 'description', 'is_acknowledged', 'created_at']


class SystemLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = SystemLog
        fields = ['id', 'level', 'message', 'created_at']
