from django.urls import path
from . import views

urlpatterns = [
    path('', views.AlertListAPIView.as_view(), name='api-alerts'),
    path('acknowledge/<int:alert_id>/', views.AcknowledgeAlertAPIView.as_view(), name='api-acknowledge'),
]
