from django.urls import path
from . import views

app_name = 'alerts'

urlpatterns = [
    path('', views.alerts_view, name='list'),
    path('acknowledge/<int:alert_id>/', views.acknowledge_alert, name='acknowledge'),
    path('logs/', views.logs_view, name='logs'),
]
