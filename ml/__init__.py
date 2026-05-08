import os
import sys
import django
from pathlib import Path

# Setup Django
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def initialize_django():
    """Ensure Django is set up before running standalone."""
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ids_project.settings')
    try:
        django.setup()
    except Exception:
        pass
