from rest_framework import serializers
from .models import TrafficFile, DetectionResult, ModelMetrics


class TrafficFileSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source='user.username', read_only=True)

    class Meta:
        model = TrafficFile
        fields = ['id', 'username', 'filename', 'file_size', 'row_count',
                  'status', 'uploaded_at', 'processed_at']
        read_only_fields = ['id', 'username', 'filename', 'file_size',
                            'row_count', 'status', 'uploaded_at', 'processed_at']


class TrafficFileUploadSerializer(serializers.ModelSerializer):
    class Meta:
        model = TrafficFile
        fields = ['file']

    def create(self, validated_data):
        file = validated_data['file']
        instance = TrafficFile(
            user=self.context['request'].user,
            file=file,
            filename=file.name,
            file_size=file.size,
        )
        instance.save()
        return instance


class DetectionResultSerializer(serializers.ModelSerializer):
    class Meta:
        model = DetectionResult
        fields = ['id', 'traffic_file', 'row_index', 'predicted_label',
                  'is_attack', 'confidence_score', 'model_used', 'detected_at']


class ModelMetricsSerializer(serializers.ModelSerializer):
    class Meta:
        model = ModelMetrics
        fields = '__all__'
