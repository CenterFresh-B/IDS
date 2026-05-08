from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Extended user model for IDS system."""
    email = models.EmailField(unique=True)
    role = models.CharField(
        max_length=20,
        choices=[('admin', 'Admin'), ('analyst', 'Analyst'), ('viewer', 'Viewer')],
        default='analyst'
    )
    organization = models.CharField(max_length=100, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    USERNAME_FIELD = 'username'
    REQUIRED_FIELDS = ['email']

    class Meta:
        verbose_name = 'User'
        verbose_name_plural = 'Users'

    def __str__(self):
        return f'{self.username} ({self.role})'
