import os
from django.utils import timezone
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from rest_framework import generics, status
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from rest_framework.parsers import MultiPartParser, FormParser

from .models import TrafficFile, DetectionResult, ModelMetrics
from .serializers import (TrafficFileSerializer, TrafficFileUploadSerializer,
                           DetectionResultSerializer, ModelMetricsSerializer)
from alerts.models import Alert, SystemLog


def get_severity(confidence, is_attack):
    if not is_attack:
        return None
    if confidence >= 0.9:
        return 'critical'
    elif confidence >= 0.75:
        return 'high'
    elif confidence >= 0.6:
        return 'medium'
    return 'low'


# ─── Template Views ────────────────────────────────────────────────────────────

@login_required
def upload_view(request):
    files = TrafficFile.objects.filter(user=request.user).order_by('-uploaded_at')[:10]
    return render(request, 'detection/upload.html', {'files': files})


@login_required
def run_detection_view(request, file_id):
    tf = get_object_or_404(TrafficFile, id=file_id, user=request.user)
    if tf.status == 'completed':
        messages.info(request, 'This file was already analyzed.')
        return redirect('detection:results', file_id=file_id)
    if tf.status == 'processing':
        messages.warning(request, 'Detection is already in progress.')
        return redirect('detection:upload')

    # Run detection
    tf.status = 'processing'
    tf.save()

    try:
        from ml.predict import predict_file
        results_data, total = predict_file(tf.file.path)
        tf.row_count = total

        attack_count = 0
        for rd in results_data:
            dr = DetectionResult.objects.create(
                traffic_file=tf,
                row_index=rd['row_index'],
                predicted_label=rd['predicted_label'],
                is_attack=rd['is_attack'],
                confidence_score=rd['confidence_score'],
                model_used='DNN',
            )
            if rd['is_attack']:
                attack_count += 1
                severity = get_severity(rd['confidence_score'], True)
                Alert.objects.create(
                    detection_result=dr,
                    traffic_file=tf,
                    attack_type=rd['predicted_label'],
                    confidence_score=rd['confidence_score'],
                    severity=severity,
                    description=f'Intrusion detected in row {rd["row_index"]} of {tf.filename}',
                )

        tf.status = 'completed'
        tf.processed_at = timezone.now()
        tf.save()
        SystemLog.objects.create(
            level='INFO', user=request.user,
            message=f'Detection completed: {attack_count}/{total} attacks in {tf.filename}'
        )
        messages.success(request, f'Detection complete! Found {attack_count} intrusions in {total} rows.')
    except FileNotFoundError as e:
        tf.status = 'failed'
        tf.save()
        SystemLog.objects.create(level='ERROR', user=request.user, message=str(e))
        messages.error(request, f'Model not trained yet. Please run: python ml/train_dnn.py')
    except Exception as e:
        tf.status = 'failed'
        tf.save()
        SystemLog.objects.create(level='ERROR', user=request.user, message=str(e))
        messages.error(request, f'Detection failed: {str(e)}')

    return redirect('detection:results', file_id=file_id)


@login_required
def results_view(request, file_id):
    tf = get_object_or_404(TrafficFile, id=file_id, user=request.user)
    results = DetectionResult.objects.filter(traffic_file=tf)
    attack_count = results.filter(is_attack=True).count()
    normal_count = results.filter(is_attack=False).count()
    context = {
        'traffic_file': tf,
        'results': results[:200],
        'attack_count': attack_count,
        'normal_count': normal_count,
        'total': results.count(),
    }
    return render(request, 'detection/results.html', context)


@login_required
def handle_upload(request):
    """Process file upload form submission."""
    if request.method == 'POST' and request.FILES.get('file'):
        f = request.FILES['file']
        tf = TrafficFile.objects.create(
            user=request.user,
            file=f,
            filename=f.name,
            file_size=f.size,
            status='pending',
        )
        messages.success(request, f'File "{f.name}" uploaded successfully!')
        return redirect('detection:run', file_id=tf.id)
    messages.error(request, 'No file selected.')
    return redirect('detection:upload')


@login_required
def all_results_view(request):
    files = TrafficFile.objects.filter(user=request.user).order_by('-uploaded_at')
    return render(request, 'detection/all_results.html', {'files': files})


@login_required
def explain_view(request, result_id):
    result = get_object_or_404(DetectionResult, id=result_id, traffic_file__user=request.user)
    
    # Provide simple attack type descriptions
    descriptions = {
        'dos': 'Denial of Service (DoS) attacks attempt to exhaust network or system resources, making services unavailable to legitimate users.',
        'probe': 'Probing involves scanning networks or hosts to gather information, identify open ports, or find vulnerabilities for future attacks.',
        'r2l': 'Remote to Local (R2L) attacks occur when an attacker sends packets to a machine over a network to gain local access as a user.',
        'u2r': 'User to Root (U2R) attacks happen when a local user exploits vulnerabilities to gain superuser (root) privileges.',
        'ddos': 'Distributed Denial of Service (DDoS) involves multiple compromised systems attacking a single target to cause a denial of service.',
        'botnet': 'Botnet traffic indicates communication with a network of compromised computers controlled by an attacker (Command and Control server).',
        'infiltration': 'Infiltration attacks bypass security controls to gain unauthorized access to internal network resources.',
        'web_attack': 'Web Attacks target web applications specifically, exploiting vulnerabilities like SQL injection, XSS, or command injection.',
        'normal': 'Normal traffic without malicious characteristics.',
        'unknown': 'The system detected an anomaly but could not definitively classify it into a known attack pattern.'
    }
    
    clarification = descriptions.get(result.predicted_label, 'No specific clarification available for this attack type.')
    
    return render(request, 'detection/explain.html', {
        'result': result,
        'clarification': clarification
    })


# ─── REST API Views ────────────────────────────────────────────────────────────

class FileUploadAPIView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        serializer = TrafficFileUploadSerializer(data=request.data, context={'request': request})
        if serializer.is_valid():
            tf = serializer.save()
            return Response(TrafficFileSerializer(tf).data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class RunDetectionAPIView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request, file_id):
        tf = get_object_or_404(TrafficFile, id=file_id, user=request.user)
        if tf.status == 'completed':
            return Response({'detail': 'Already analyzed.'})
        tf.status = 'processing'
        tf.save()
        try:
            from ml.predict import predict_file
            results_data, total = predict_file(tf.file.path)
            tf.row_count = total
            attack_count = 0
            for rd in results_data:
                dr = DetectionResult.objects.create(
                    traffic_file=tf, **rd, model_used='DNN'
                )
                if rd['is_attack']:
                    attack_count += 1
                    Alert.objects.create(
                        detection_result=dr, traffic_file=tf,
                        attack_type=rd['predicted_label'],
                        confidence_score=rd['confidence_score'],
                        severity=get_severity(rd['confidence_score'], True),
                    )
            tf.status = 'completed'
            tf.processed_at = timezone.now()
            tf.save()
            return Response({'status': 'completed', 'total': total, 'attacks': attack_count})
        except Exception as e:
            tf.status = 'failed'
            tf.save()
            return Response({'error': str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


class DetectionResultListAPIView(generics.ListAPIView):
    serializer_class = DetectionResultSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        qs = DetectionResult.objects.filter(traffic_file__user=self.request.user)
        file_id = self.request.query_params.get('file_id')
        if file_id:
            qs = qs.filter(traffic_file_id=file_id)
        return qs


class TrafficFileListAPIView(generics.ListAPIView):
    serializer_class = TrafficFileSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return TrafficFile.objects.filter(user=self.request.user)


class ModelMetricsAPIView(generics.ListAPIView):
    serializer_class = ModelMetricsSerializer
    permission_classes = [IsAuthenticated]
    queryset = ModelMetrics.objects.all()
