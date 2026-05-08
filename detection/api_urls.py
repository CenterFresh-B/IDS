from django.urls import path
from . import views

urlpatterns = [
    path('upload/', views.FileUploadAPIView.as_view(), name='api-upload'),
    path('run/<int:file_id>/', views.RunDetectionAPIView.as_view(), name='api-run'),
    path('results/', views.DetectionResultListAPIView.as_view(), name='api-results'),
    path('files/', views.TrafficFileListAPIView.as_view(), name='api-files'),
    path('metrics/', views.ModelMetricsAPIView.as_view(), name='api-metrics'),
]
