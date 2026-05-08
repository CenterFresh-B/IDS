from django.utils import timezone
from django.shortcuts import render, get_object_or_404
from django.contrib.auth.decorators import login_required
from rest_framework import generics, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated

from .models import Alert, SystemLog
from .serializers import AlertSerializer, SystemLogSerializer


# ─── Template Views ────────────────────────────────────────────────────────────

@login_required
def alerts_view(request):
    alerts = Alert.objects.filter(traffic_file__user=request.user).order_by('-created_at')
    critical = alerts.filter(severity='critical').count()
    high = alerts.filter(severity='high').count()
    medium = alerts.filter(severity='medium').count()
    low = alerts.filter(severity='low').count()
    context = {
        'alerts': alerts[:200],
        'critical_count': critical,
        'high_count': high,
        'medium_count': medium,
        'low_count': low,
        'total_count': alerts.count(),
    }
    return render(request, 'alerts/alerts.html', context)


@login_required
def acknowledge_alert(request, alert_id):
    from django.http import JsonResponse
    alert = get_object_or_404(Alert, id=alert_id, traffic_file__user=request.user)
    alert.is_acknowledged = True
    alert.acknowledged_by = request.user
    alert.acknowledged_at = timezone.now()
    alert.save()
    return JsonResponse({'status': 'ok'})


@login_required
def logs_view(request):
    logs = SystemLog.objects.all().order_by('-created_at')[:100]
    return render(request, 'alerts/logs.html', {'logs': logs})


# ─── REST API Views ────────────────────────────────────────────────────────────

class AlertListAPIView(generics.ListAPIView):
    serializer_class = AlertSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Alert.objects.filter(traffic_file__user=self.request.user)


class AcknowledgeAlertAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, alert_id):
        alert = get_object_or_404(Alert, id=alert_id, traffic_file__user=request.user)
        alert.is_acknowledged = True
        alert.acknowledged_by = request.user
        alert.acknowledged_at = timezone.now()
        alert.save()
        return Response({'status': 'acknowledged'})
