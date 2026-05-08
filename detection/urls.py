from django.urls import path
from . import views

app_name = 'detection'

urlpatterns = [
    path('upload/', views.upload_view, name='upload'),
    path('upload/handle/', views.handle_upload, name='handle_upload'),
    path('run/<int:file_id>/', views.run_detection_view, name='run'),
    path('results/<int:file_id>/', views.results_view, name='results'),
    path('results/', views.all_results_view, name='all_results'),
    path('explain/<int:result_id>/', views.explain_view, name='explain'),
]
