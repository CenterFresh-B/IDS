from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated

from detection.models import TrafficFile, DetectionResult
from alerts.models import Alert


@login_required
def index(request):
    user = request.user
    files = TrafficFile.objects.filter(user=user)
    results = DetectionResult.objects.filter(traffic_file__user=user)
    alerts = Alert.objects.filter(traffic_file__user=user)

    total_files = files.count()
    total_scanned = results.count()
    total_attacks = results.filter(is_attack=True).count()
    total_normal = results.filter(is_attack=False).count()
    total_alerts = alerts.count()
    unack_alerts = alerts.filter(is_acknowledged=False).count()

    # Attack type breakdown
    attack_breakdown = (
        results.filter(is_attack=True)
        .values('predicted_label')
        .annotate(count=Count('id'))
        .order_by('-count')
    )

    # Severity breakdown
    severity_breakdown = (
        alerts.values('severity')
        .annotate(count=Count('id'))
        .order_by('-count')
    )

    # Recent activity
    recent_files = files.order_by('-uploaded_at')[:5]
    recent_alerts = alerts.order_by('-created_at')[:5]

    context = {
        'total_files': total_files,
        'total_scanned': total_scanned,
        'total_attacks': total_attacks,
        'total_normal': total_normal,
        'total_alerts': total_alerts,
        'unack_alerts': unack_alerts,
        'attack_rate': round(total_attacks / total_scanned * 100, 1) if total_scanned else 0,
        'attack_breakdown': list(attack_breakdown),
        'severity_breakdown': list(severity_breakdown),
        'recent_files': recent_files,
        'recent_alerts': recent_alerts,
    }
    return render(request, 'dashboard/dashboard.html', context)


def landing(request):
    if request.user.is_authenticated:
        return redirect('dashboard:index')
    return render(request, 'dashboard/landing.html')


# ─── REST API Views ────────────────────────────────────────────────────────────

class DashboardStatsAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        user = request.user
        results = DetectionResult.objects.filter(traffic_file__user=user)
        alerts = Alert.objects.filter(traffic_file__user=user)
        total_scanned = results.count()
        total_attacks = results.filter(is_attack=True).count()

        attack_breakdown = list(
            results.filter(is_attack=True)
            .values('predicted_label')
            .annotate(count=Count('id'))
            .order_by('-count')
        )
        severity_breakdown = list(
            alerts.values('severity')
            .annotate(count=Count('id'))
            .order_by('-count')
        )

        return Response({
            'total_files': TrafficFile.objects.filter(user=user).count(),
            'total_scanned': total_scanned,
            'total_attacks': total_attacks,
            'total_normal': total_scanned - total_attacks,
            'total_alerts': alerts.count(),
            'unack_alerts': alerts.filter(is_acknowledged=False).count(),
            'attack_rate': round(total_attacks / total_scanned * 100, 1) if total_scanned else 0,
            'attack_breakdown': attack_breakdown,
            'severity_breakdown': severity_breakdown,
        })
