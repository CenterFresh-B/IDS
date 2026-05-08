from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', include('dashboard.urls')),
    path('accounts/', include('accounts.urls')),
    path('detection/', include('detection.urls')),
    path('alerts/', include('alerts.urls')),
    # REST API endpoints
    path('api/auth/', include('accounts.api_urls')),
    path('api/detection/', include('detection.api_urls')),
    path('api/alerts/', include('alerts.api_urls')),
    path('api/dashboard/', include('dashboard.api_urls')),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT) \
  + static(settings.STATIC_URL, document_root=settings.STATIC_ROOT)
